"""A local, fail-closed guard that sits outside the model.

The model can ask. Plain code between its choice and the action decides.
Every path that is not a clear "yes" is a "no":
  - action not on the allowlist           -> deny
  - kill switch on, or its state unreadable -> deny
  - approval needed and approver says no, times out, errors or is missing -> deny
  - evidence log cannot be written        -> deny (no record, no action)
  - stop pulled while approval was pending -> deny
  - cost cap set and spent + reserved + worst case would go over it -> deny
  - cost cap set and the worst-case cost is missing or not usable  -> deny
  - cost cap set and the spend state is unreadable                 -> deny
Anyone may pull the stop. Only the named stop owner can lift it.
"""
from __future__ import annotations

import contextlib
import errno
import functools
import hashlib
import inspect
import hmac
import json
import os
import re
import stat
import sys
import tempfile
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Optional

from .costcap import CostLedger, CostStateCorrupt, fmt, to_amount
from .locks import (
    WIN_FILE_RETRY_TIMEOUT_S,
    file_lock,
    is_lock_contention,
    is_lock_held,
    is_win_sharing_error,
    thread_lock,
    win_retry_replace,
)
from .log import EvidenceLog, payload_digest

Approver = Callable[[str, Any, str], bool]

# Exact format of per-stop marker suffixes written by kill(): <ns>-<pid>-<32hex>.
_HOLD_ID_RE = re.compile(r"^\d+-\d+-[0-9a-f]{32}$")
# Exact format of random suffix in tempfile.mkstemp temp files (no dots).
_TEMP_RAND_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def _deferred_kind(fn: Any) -> Optional[str]:
    """'async', 'generator' or 'async generator' if calling fn only returns an
    object whose body runs later; otherwise None. Looks through
    functools.partial and at a callable object's __call__."""
    seen = set()
    while isinstance(fn, functools.partial) and id(fn) not in seen:
        seen.add(id(fn))
        fn = fn.func
    targets = [fn]
    if not (inspect.isroutine(fn) or inspect.isclass(fn)):
        targets.append(getattr(fn, "__call__", None))
    elif inspect.isclass(fn):
        targets.append(getattr(fn, "__call__", None))
    for t in targets:
        if t is None:
            continue
        if inspect.iscoroutinefunction(t):
            return "async"
        if inspect.isasyncgenfunction(t):
            return "async generator"
        if inspect.isgeneratorfunction(t):
            return "generator"
    return None


def _deferred_result_kind(result: Any) -> Optional[str]:
    if inspect.iscoroutine(result):
        return "coroutine"
    if inspect.isasyncgen(result):
        return "async generator"
    if inspect.isgenerator(result):
        return "generator"
    if inspect.isawaitable(result):
        return "awaitable"
    return None


def _close_deferred(result: Any) -> None:
    """Close an un-awaited coroutine or generator so its body does not run."""
    try:
        if inspect.isasyncgen(result):
            result.aclose().close()
        elif inspect.iscoroutine(result) or inspect.isgenerator(result):
            result.close()
        else:
            close = getattr(result, "close", None)
            if callable(close):
                close()
    except Exception:
        pass


def _store_reservation(tool_context: Any, rid: str) -> None:
    """Hand the reservation id to a later callback through tool_context.state.

    The shared key keeps its old meaning for existing callbacks. When the
    context names its function call, the id is also written under a key for
    that call alone, which a parallel call cannot overwrite. Any failure only
    means the id is not stored; the hold stays open and still counts."""
    try:
        state = getattr(tool_context, "state", None)
        if state is None:
            return
        try:
            state["stop_authority_reservation_id"] = rid
        except Exception:
            pass
        try:
            call_id = getattr(tool_context, "function_call_id", None)
        except Exception:
            call_id = None
        if isinstance(call_id, str) and call_id:
            state[f"stop_authority_reservation_id:{call_id}"] = rid
    except Exception:
        pass


class Stopped(Exception):
    """Raised by a guarded function when the guard says no."""

    def __init__(self, decision: "Decision"):
        super().__init__(f"{decision.code}: {decision.reason}")
        self.decision = decision


@dataclass(frozen=True)
class Decision:
    allowed: bool
    code: str
    reason: str
    action: str
    agent_id: str
    stop_owner: str
    entry_hash: Optional[str] = None
    reservation_id: Optional[str] = None  # set when this yes holds budget under a cost cap

    def __bool__(self) -> bool:  # lets you write `if sa.guard(...):`
        return self.allowed


_WIN_INVALID_CHARS = set('*?|"<>:')
_WIN_RESERVED_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
    | {f"COM{i}" for i in range(0, 10)}
    | {f"LPT{i}" for i in range(0, 10)}
    | {"COM\u00b9", "COM\u00b2", "COM\u00b3", "LPT\u00b9", "LPT\u00b2", "LPT\u00b3"}
)


def _check_agent_id(agent_id: Any, *, windows: Optional[bool] = None) -> None:
    """agent_id names files inside state_dir (<agent_id>.kill.json and others).
    Refuse ids that would put those files somewhere else, and on Windows
    refuse characters or device names that Windows cannot store."""
    if not isinstance(agent_id, str) or not agent_id.strip():
        raise ValueError("agent_id must be a non-empty name")
    if ("/" in agent_id or "\\" in agent_id or "\0" in agent_id or agent_id in {".", ".."}
            or agent_id.startswith("..") or Path(agent_id).name != agent_id):
        raise ValueError("agent_id must be a plain name, with no path separators or '..'")
    is_win = (os.name == "nt") if windows is None else windows
    if is_win:
        if any(ch in _WIN_INVALID_CHARS or ord(ch) < 32 for ch in agent_id):
            raise ValueError(
                "agent_id contains characters Windows does not allow in file names "
                "(* ? | \" < > : or control characters)"
            )
        if agent_id.endswith(".") or agent_id.endswith(" "):
            raise ValueError("agent_id cannot end with a dot or space on Windows")
        base = agent_id.split(".", 1)[0].rstrip(" ").upper()
        if base in _WIN_RESERVED_NAMES:
            raise ValueError(f"agent_id '{agent_id}' uses a reserved Windows device name")


def _is_case_insensitive_fs(state_dir: Path) -> bool:
    """True when state_dir is on a filesystem that treats file names without case.
    Skips symlinks and temp files, ignores entries that vanish mid-probe, and
    returns True (fail-safe: keeps stops unified) on genuine doubt."""
    try:
        with os.scandir(state_dir) as it:
            for entry in it:
                try:
                    if entry.is_symlink():
                        continue
                except OSError:
                    continue
                name = entry.name
                if name.endswith(".tmp") or name.startswith(".sa-case-"):
                    continue
                swapped = name.swapcase()
                if swapped != name:
                    other = state_dir / swapped
                    try:
                        return os.path.samefile(entry.path, other)
                    except FileNotFoundError:
                        # Only conclude case-sensitive if entry itself still exists.
                        if not os.path.lexists(entry.path):
                            continue
                        return False
                    except OSError:
                        continue
    except OSError:
        pass
    try:
        fd, tmp_path = tempfile.mkstemp(dir=state_dir, prefix=".sa-case-a-", suffix=".tmp")
        os.close(fd)
        try:
            p = Path(tmp_path)
            other = p.with_name(p.name.swapcase())
            try:
                return os.path.samefile(p, other)
            except FileNotFoundError:
                if os.path.lexists(p):
                    return False
                return True
        finally:
            with contextlib.suppress(OSError):
                os.unlink(tmp_path)
    except OSError:
        return True


@dataclass
class Policy:
    allow: set[str] = field(default_factory=set)
    require_approval: set[str] = field(default_factory=set)

    @classmethod
    def from_dict(cls, d: dict) -> "Policy":
        return cls(set(d.get("allow", [])), set(d.get("require_approval", [])))


class StopAuthority:
    def __init__(
        self,
        agent_id: str,
        stop_owner: str,
        *,
        allow: Iterable[str] = (),
        require_approval: Iterable[str] = (),
        approver: Optional[Approver] = None,
        backup: Optional[str] = None,
        state_dir: str | os.PathLike = ".stop_authority",
        owner_key_sha256: Optional[str] = None,
        cost_cap: Any = None,
    ):
        if not stop_owner or not stop_owner.strip():
            raise ValueError("a guard needs a named stop owner; a team or blank is not a name")
        _check_agent_id(agent_id)
        self.agent_id = agent_id
        self.stop_owner = stop_owner
        self.backup = backup
        self.policy = Policy(set(allow), set(require_approval))
        # Anything that needs approval must also be allowed to run at all.
        self.policy.allow |= self.policy.require_approval
        self.approver = approver
        self.owner_key_sha256 = owner_key_sha256
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self._case_insensitive = _is_case_insensitive_fs(self.state_dir)
        self._agent_id_cf = self.agent_id.casefold()
        self.kill_file = self.state_dir / f"{agent_id}.kill.json"
        self.log = EvidenceLog(self.state_dir / f"{agent_id}.log.jsonl")
        # Optional pre-call cost cap. None means no cap and no change in behavior.
        if cost_cap is None:
            self.cost_cap = None
        else:
            cap = to_amount(cost_cap)
            if cap is None:
                raise ValueError("cost_cap must be a finite number that is zero or more")
            self.cost_cap = cap
        self.costs = CostLedger(self.state_dir, agent_id)
        # With no cost cap, a log lock file that is missing and cannot be created
        # (read-only folder) does not block the log write. See EvidenceLog._lock.
        self.log.lock_required = self.cost_cap is not None

    # ---- kill switch (state lives in a file, outside the model) ----
    def _switch_lock_path(self) -> Path:
        return self.state_dir / f"{self.agent_id}.kill.lock"

    def _switch_lock(self):
        """One lock for kill() and lift(), held across both the kill file write
        and the log write, so the two cannot interleave."""
        return file_lock(self._switch_lock_path(), "the kill switch")

    def _hold_path(self) -> Path:
        return self.state_dir / f"{self.agent_id}.stop.hold"

    def _new_hold_path(self) -> Path:
        stop_id = f"{time.time_ns():020d}-{os.getpid()}-{uuid.uuid4().hex}"
        return self.state_dir / f"{self.agent_id}.stop.hold.{stop_id}"

    def _same_agent_id(self, other: Any) -> bool:
        if not isinstance(other, str):
            return False
        if self._case_insensitive:
            return other.casefold() == self._agent_id_cf
        return other == self.agent_id

    def _is_hold_marker_name(self, name: str) -> bool:
        """True only for this agent's exact legacy <agent_id>.stop.hold or a
        per-stop <agent_id>.stop.hold.<ns>-<pid>-<32hex> marker written by
        kill(). Never matches another agent's files. On a case-insensitive
        filesystem, agent_id matching ignores case so case-only IDs share one
        consistent stop state instead of losing stops."""
        if self._case_insensitive:
            exact_cf = f"{self._agent_id_cf}.stop.hold"
            if name.casefold() == exact_cf:
                return True
            dot_idx = name.rfind(".")
            if dot_idx <= 0:
                return False
            if name[:dot_idx].casefold() != exact_cf:
                return False
            return bool(_HOLD_ID_RE.fullmatch(name[dot_idx + 1:]))
        exact = f"{self.agent_id}.stop.hold"
        if name == exact:
            return True
        prefix = exact + "."
        if not name.startswith(prefix):
            return False
        return bool(_HOLD_ID_RE.fullmatch(name[len(prefix):]))

    def _list_hold_markers(self) -> set[Path]:
        """Return all stop markers for this agent: exact legacy
        <agent_id>.stop.hold and per-stop <agent_id>.stop.hold.<id> entries
        whose suffix matches the exact format kill() writes. Raises OSError
        if state_dir cannot be listed so callers fail closed."""
        found: set[Path] = set()
        with os.scandir(self.state_dir) as it:
            for entry in it:
                if self._is_hold_marker_name(entry.name):
                    found.add(Path(entry.path))
        return found

    def _hold_present(self) -> bool:
        try:
            return bool(self._list_hold_markers())
        except OSError:
            return True

    def _write_hold(self, path: Path, state: dict) -> tuple[bool, Optional[OSError]]:
        """Write one stop marker immediately with no lock.
        Returns (True, None) if path was created (even if os.write later fails,
        e.g. ENOSPC, the created file stays on disk so guard() fails closed),
        or (False, exc) if the file could not be created."""
        try:
            flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NONBLOCK", 0)
            fd = os.open(path, flags, 0o666)
            try:
                with contextlib.suppress(OSError):
                    os.write(fd, json.dumps(state).encode("utf-8"))
            finally:
                os.close(fd)
            return True, None
        except OSError as exc:
            return False, exc

    def _restore_kill_file_from_markers(self, markers: set[Path]) -> None:
        """Ensure kill.json says killed: True using the newest readable regular
        marker file so kill.json agrees with the marker and log. Never opens
        symlinks, directories, or FIFOs."""
        try:
            if self.kill_file.exists() or self.kill_file.is_symlink():
                cur = json.loads(self.kill_file.read_text(encoding="utf-8"))
                if isinstance(cur, dict) and cur.get("killed") is True:
                    return
        except Exception:
            return  # unreadable kill file already fails closed
        state: dict = {
            "killed": True, "by": "unknown", "reason": "stop active",
            "scope": ["all"], "ts": time.time(),
        }
        for m in sorted(markers, key=lambda p: p.name, reverse=True):
            try:
                if not stat.S_ISREG(m.lstat().st_mode):
                    continue
                data = json.loads(m.read_text(encoding="utf-8"))
                if isinstance(data, dict) and data.get("killed") is True:
                    state = data
                    break
            except Exception:
                continue
        try:
            self._write_kill_file(state)
        except OSError:
            with contextlib.suppress(OSError):
                self._write_stop_in_place(state)

    def _read_prior_kill_state(self) -> dict:
        """Snapshot the current killed: True state before lift() overwrites
        kill.json, so it can be restored if the final log write fails."""
        try:
            if self.kill_file.exists() and not self.kill_file.is_symlink():
                cur = json.loads(self.kill_file.read_text(encoding="utf-8"))
                if isinstance(cur, dict) and cur.get("killed") is True:
                    return cur
        except Exception:
            pass
        return {
            "killed": True, "by": "unknown",
            "reason": "lift log write failed; agent stays stopped",
            "scope": ["all"], "ts": time.time(),
        }

    def _rollback_kill_file(self, prior_state: Optional[dict]) -> None:
        """Restore kill.json to killed: True if the final lift log write fails.
        Even if both writes fail, kill.json still holds the uncommitted lift_id
        which fails closed."""
        state = prior_state if isinstance(prior_state, dict) and prior_state.get("killed") is True else {
            "killed": True, "by": "unknown",
            "reason": "lift log write failed; agent stays stopped",
            "scope": ["all"], "ts": time.time(),
        }
        try:
            self._write_kill_file(state)
        except OSError:
            with contextlib.suppress(OSError):
                self._write_stop_in_place(state)

    def _try_switch_lock(self, wait_s: float = 0.5):
        """Try to take the kill switch lock for kill(), for at most wait_s seconds
        across both threads in this process and other processes.

        Returns (tlock, fd) if acquired, or None if the lock is busy, already held
        by the current thread (e.g. a signal handler during lift), or cannot be
        used (missing and not creatable, a directory, a FIFO, a symlink loop, no
        permission). kill() then proceeds without the lock."""
        path = self._switch_lock_path()
        if is_lock_held(path):
            return None
        deadline = time.monotonic() + wait_s
        try:
            tlock = thread_lock(os.path.normcase(str(path.resolve())))
        except (OSError, RuntimeError):
            return None
        if not tlock.acquire(timeout=wait_s):
            return None
        fd = None
        try:
            if os.name == "nt":  # pragma: no cover - Windows path, not run in tests
                lock_mod = None
            else:
                import fcntl
                lock_mod = fcntl
            flags_rw = os.O_RDWR | os.O_CREAT | getattr(os, "O_NONBLOCK", 0)
            flags_ro = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
            writable = True
            try:
                fd = os.open(path, flags_rw, 0o666)
            except OSError:
                writable = False
                try:
                    fd = os.open(path, flags_ro)
                except OSError:
                    tlock.release()
                    return None
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                os.close(fd)
                tlock.release()
                return None
            while True:
                try:
                    if lock_mod is None:  # pragma: no cover - Windows path, not run in tests
                        import msvcrt
                        if writable and os.fstat(fd).st_size == 0:
                            os.write(fd, b"\0")
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    else:
                        lock_mod.flock(fd, lock_mod.LOCK_EX | lock_mod.LOCK_NB)
                    return (tlock, fd)
                except OSError as exc:
                    if not is_lock_contention(exc) or time.monotonic() >= deadline:
                        os.close(fd)
                        tlock.release()
                        return None
                    time.sleep(0.005)
        except BaseException:
            if fd is not None:
                with contextlib.suppress(OSError):
                    os.close(fd)
            with contextlib.suppress(RuntimeError):
                tlock.release()
            return None

    @staticmethod
    def _release_switch_lock(handle) -> None:
        tlock, fd = handle
        try:
            if os.name == "nt":  # pragma: no cover - Windows path, not run in tests
                import msvcrt
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        with contextlib.suppress(OSError):
            os.close(fd)
        with contextlib.suppress(RuntimeError):
            tlock.release()

    @staticmethod
    def _default_file_mode() -> int:
        """Thread-safe default mode for a new kill file, respecting Linux umask
        without mutating process umask."""
        try:
            with open("/proc/self/status", "r") as fh:
                for line in fh:
                    if line.startswith("Umask:"):
                        mask = int(line.split(":", 1)[1].strip(), 8)
                        return 0o666 & ~mask
        except OSError:
            pass
        return 0o644

    def _is_temp_kill_name(self, name: str) -> bool:
        """True only for temp files created by this agent's _write_kill_file:
        .<agent_id>.kill.<rand>.tmp where <rand> has no dots."""
        if self._case_insensitive:
            if not name.casefold().endswith(".tmp"):
                return False
            stem = name[:-4]
            dot_idx = stem.rfind(".")
            if dot_idx <= 0:
                return False
            if stem[:dot_idx].casefold() != f".{self._agent_id_cf}.kill":
                return False
            return bool(_TEMP_RAND_RE.fullmatch(stem[dot_idx + 1:]))
        prefix = f".{self.agent_id}.kill."
        if not (name.startswith(prefix) and name.endswith(".tmp")):
            return False
        return bool(_TEMP_RAND_RE.fullmatch(name[len(prefix):-4]))

    def _cleanup_stale_temps(self, max_age_s: float = 60.0) -> None:
        """Remove old leftover .<agent>.kill.<rand>.tmp regular files from
        crashed writes. Only touches regular files older than max_age_s so an
        active writer's temp file or another agent's file is never removed."""
        cutoff = time.time() - max_age_s
        try:
            with os.scandir(self.state_dir) as it:
                for entry in it:
                    if self._is_temp_kill_name(entry.name):
                        with contextlib.suppress(OSError):
                            st = entry.stat(follow_symlinks=False)
                            if stat.S_ISREG(st.st_mode) and st.st_mtime < cutoff:
                                os.unlink(entry.path)
        except OSError:
            pass

    def _write_kill_file(self, state: dict) -> None:
        """Write the kill file in one step: write a temp file, then replace.
        A reader never sees a half-written file, even if a writer crashes."""
        fd, tmp = tempfile.mkstemp(dir=self.state_dir, prefix=f".{self.agent_id}.kill.", suffix=".tmp")
        try:
            # mkstemp makes the file private (0600). Keep the mode a normal write gives.
            try:
                mode = self.kill_file.stat().st_mode & 0o777
            except OSError:
                mode = self._default_file_mode()
            if os.name == "nt":
                # Keep temp file writable so cleanup unlink never fails on Windows.
                mode |= stat.S_IWRITE
            with contextlib.suppress(OSError):
                os.chmod(tmp, mode)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(state))
                fh.flush()
                os.fsync(fh.fileno())
            retry_timeout = 0.25 if state.get("killed") is True else WIN_FILE_RETRY_TIMEOUT_S
            win_retry_replace(tmp, self.kill_file, timeout=retry_timeout)
        except BaseException:
            if os.name == "nt":
                with contextlib.suppress(OSError):
                    os.chmod(tmp, 0o666)
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise
        self._cleanup_stale_temps()

    def _write_stop_in_place(self, state: dict) -> None:
        """Last resort for a stop: write the kill file directly, as 0.2.4 did.
        Used only when the temp file and replace cannot be done, for example a
        folder that cannot create new files or a Windows replace contention.
        A torn write reads as stopped."""
        payload = json.dumps(state)
        if os.name != "nt":
            with open(self.kill_file, "w", encoding="utf-8") as fh:
                fh.write(payload)
                fh.flush()
                with contextlib.suppress(OSError):
                    os.fsync(fh.fileno())
            return
        deadline = time.monotonic() + 0.25
        delay = 0.005
        while True:
            try:
                with open(self.kill_file, "w", encoding="utf-8") as fh:
                    fh.write(payload)
                    fh.flush()
                    with contextlib.suppress(OSError):
                        os.fsync(fh.fileno())
                return
            except OSError as exc:
                if not is_win_sharing_error(exc):
                    raise
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise
                time.sleep(min(delay, remaining))
                delay = min(delay * 2, 0.05)

    def _unlink_marker(self, marker: Path, *, timeout: float = WIN_FILE_RETRY_TIMEOUT_S) -> None:
        """Remove one stop marker during an authorized lift.
        On Windows, clears the read-only attribute on regular marker files
        (never following symlinks) and retries briefly if another program has
        the file open, raising a clear error with the agent still stopped if
        deletion still fails."""
        if os.name != "nt":
            with contextlib.suppress(FileNotFoundError):
                marker.unlink()
            return
        deadline = time.monotonic() + max(0.0, timeout)
        delay = 0.005
        cleared_ro = False
        while True:
            try:
                marker.unlink()
                return
            except FileNotFoundError:
                return
            except OSError as exc:
                if isinstance(exc, PermissionError) and not cleared_ro:
                    cleared_ro = True
                    try:
                        st = marker.lstat()
                        if stat.S_ISREG(st.st_mode) and not (st.st_mode & stat.S_IWRITE):
                            os.chmod(marker, st.st_mode | stat.S_IWRITE)
                            continue
                    except FileNotFoundError:
                        return
                    except OSError:
                        pass
                if not is_win_sharing_error(exc):
                    raise
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise PermissionError(
                        errno.EACCES,
                        f"the stop was not lifted: could not remove stop marker {marker} "
                        "(another program may have it open, or it is not writable). "
                        "The agent stays stopped. Close the program or fix permissions, then lift again.",
                        str(marker),
                    ) from exc
                time.sleep(min(delay, remaining))
                delay = min(delay * 2, 0.05)

    def _log_stop_state(self, expected_lift_id: Optional[str] = None) -> Optional[bool]:
        """What this guard's own log says about the stop.
        True: the latest stop or owner lift for this agent is a stop, or
          expected_lift_id was given (from a kill.json written by lift()) and
          is not yet recorded as the latest lift entry in the log.
        False: it is an owner lift (matching expected_lift_id when given).
        None: the log has neither (and expected_lift_id is None), or there is no log.
        A log that exists but cannot be read or fails verification counts as stopped."""
        from .log import verify
        try:
            path = self.log.path
            if not path.exists():
                # A dangling symlink is not "no log": something was put there.
                if path.is_symlink():
                    return True
                return True if expected_lift_id is not None else None
            with self.log._lock():
                ok, _, _ = verify(path)
                if not ok:
                    return True
                last_event = None
                last_lift_id = None
                for e in self.log.entries():
                    if self._same_agent_id(e.get("agent_id")) and e.get("event") in ("stop", "lift"):
                        last_event = e.get("event")
                        last_lift_id = e.get("lift_id")
                if expected_lift_id is not None:
                    if last_event == "lift" and last_lift_id == expected_lift_id:
                        return False
                    return True
                return None if last_event is None else last_event == "stop"
        except Exception:
            return True

    def _kill_state(self) -> dict:
        """The kill switch state. The kill file alone is not trusted to say
        'not stopped': the stop marker file and the guard's own log are also
        checked, and a stop with no owner lift after it keeps the agent
        stopped. Only an owner lift removes the marker and writes a lift entry."""
        try:
            present = self.kill_file.exists() or self.kill_file.is_symlink()
        except OSError:
            present = True
        if not present:
            # No kill file: normal before the first stop. After a stop, a missing
            # file means it was deleted, unless the owner lifted the stop.
            if self._hold_present():
                return {"killed": True, "by": "unknown", "reason": "stop active"}
            if self._log_stop_state():
                return {"killed": True, "by": "unknown", "reason": "kill state missing after a stop"}
            return {"killed": False}
        try:
            state = json.loads(self.kill_file.read_text(encoding="utf-8"))
            if not isinstance(state, dict):
                raise ValueError("kill state is not an object")
        except Exception:
            # Unreadable switch counts as pulled. Fail closed.
            return {"killed": True, "by": "unknown", "reason": "kill state unreadable"}
        killed = state.get("killed")
        if killed is True:
            return state
        if self._hold_present():
            return {"killed": True, "by": "unknown", "reason": "stop active"}
        if killed is False:
            # Only lift() writes killed: false. If lift_id is present, it must
            # be a non-empty string matching the latest lift entry in the log.
            if "lift_id" in state:
                lift_id = state.get("lift_id")
                if not isinstance(lift_id, str) or not lift_id:
                    return {"killed": True, "by": "unknown", "reason": "kill state unreadable"}
            else:
                lift_id = None
            if self._log_stop_state(expected_lift_id=lift_id):
                return {"killed": True, "by": "unknown", "reason": "kill state cleared without an owner lift"}
            return state
        # killed missing, or not a true/false value (0, null, ""): not a state
        # this guard writes. Count it as pulled.
        return {"killed": True, "by": "unknown", "reason": "kill state unreadable"}

    def is_killed(self) -> bool:
        return bool(self._kill_state().get("killed"))

    def kill(self, by: str, reason: str = "", scope: Iterable[str] = ("all",)):
        """Anyone may pull the stop. It takes effect immediately via a uniquely
        named stop marker file before waiting for any lock, and the stop (who,
        when, scope) goes into the kill file and hash-chained log.

        A stop is never blocked or prevented by the kill switch lock, temp file,
        replace, fsync or chmod problems. If the marker cannot be written, kill()
        still writes the kill file (atomic, falling back to a direct write). If
        nothing can be written, a clear error is raised."""
        from .leak import StopEvent, record_stop
        from datetime import datetime, timezone
        stop = StopEvent(self.agent_id, by, datetime.now(timezone.utc), list(scope), reason)
        state = {"killed": True, "by": by, "reason": reason,
                 "scope": stop.scope, "ts": stop.at.timestamp()}
        m1 = self._new_hold_path()
        try:
            old_markers = self._list_hold_markers()
        except OSError:
            old_markers = set()
        # 1. Take effect immediately with no lock via a unique marker no active
        #    lift() saw when it started. If the unique name fails (for example
        #    the 260-character Windows path limit), try the shorter legacy marker
        #    <agent_id>.stop.hold right away.
        m1_ok, m1_err = self._write_hold(m1, state)
        fb1_ok = False
        if not m1_ok:
            fb1_ok, _ = self._write_hold(self._hold_path(), state)
        # 2. Try the kill switch lock for a short bounded time (at most 0.5 s).
        lock_handle = self._try_switch_lock(0.5)
        kill_file_err: Optional[OSError] = None
        log_err: Optional[BaseException] = None
        m2 = self._new_hold_path()
        m2_ok, m2_err = False, None
        fb2_ok = False
        m3_ok, m3_err = False, None
        fb3_ok = False
        try:
            # 3. Write the kill file (atomic, falling back to a direct write).
            #    Even if both fail, continue so the marker and log still record the stop.
            try:
                self._write_kill_file(state)
            except OSError:
                try:
                    self._write_stop_in_place(state)
                except OSError as exc:
                    kill_file_err = exc
            # 4. Write a fresh unique marker (distinct from step 1's m1) so any
            #    lift() that snapshotted m1 before step 2 cannot delete it.
            m2_ok, m2_err = self._write_hold(m2, state)
            if not m2_ok:
                fb2_ok, _ = self._write_hold(self._hold_path(), state)
            # 5. Record the stop in the hash-chained log.
            try:
                record_stop(self.log, stop)
            except BaseException as exc:
                log_err = exc
            # 5b. Whether the log write succeeded or failed, if we did not hold
            #     the switch lock or any earlier step failed, write a fresh unique
            #     marker m3 as the last state change so any lift whose snapshot
            #     saw m1 and m2 while kill() was still running cannot clear the stop.
            if lock_handle is None or log_err is not None or kill_file_err is not None:
                m3 = self._new_hold_path()
                m3_ok, m3_err = self._write_hold(m3, state)
                if not m3_ok:
                    fb3_ok, _ = self._write_hold(self._hold_path(), state)
            # 6. Under the switch lock, when kill succeeded cleanly and m2 is on
            #    disk, prune our own m1 and pre-existing old_markers so repeated
            #    kills do not pile up files. Never prune on error or without lock.
            if (lock_handle is not None and m2_ok and m2.exists()
                    and log_err is None and kill_file_err is None):
                to_prune = set(old_markers)
                if m1 != m2:
                    to_prune.add(m1)
                for old in to_prune:
                    if old != m2:
                        with contextlib.suppress(OSError):
                            old.unlink()
        finally:
            if lock_handle is not None:
                self._release_switch_lock(lock_handle)
        if log_err is not None and not m3_ok and (lock_handle is None or not fb3_ok):
            msg = (
                f"could not record the stop in the log ({log_err}) or write a backup stop marker "
                f"({m3_err}); the agent may not be stopped"
            )
            if isinstance(kill_file_err, PermissionError) or isinstance(log_err, PermissionError):
                raise PermissionError(errno.EACCES, msg) from log_err
            raise RuntimeError(msg) from log_err
        if kill_file_err is not None:
            raise kill_file_err
        if log_err is not None:
            raise log_err
        if not (m1_ok or m2_ok) and not (fb1_ok or fb2_ok) and lock_handle is None:
            err = m1_err or m2_err
            raise RuntimeError(
                f"could not create stop marker ({err}) while the kill switch lock was busy; "
                "the stop was written to the kill file and log, verify the agent is stopped"
            ) from err
        return stop

    def _log_problem(self) -> Optional[str]:
        """Why this guard's log cannot take a lift, or None if it can.
        A missing log is not a problem unless it existed when the lift began.
        Verifies the hash chain and counts this agent's stop entries in complete
        lines ending at or before self._seen_log_size in one single pass under
        the log lock, storing the count on self._last_checked_stop_count."""
        from .log import GENESIS, _canonical
        path = self.log.path
        seen_size = getattr(self, "_seen_log_size", None)
        seen_id = getattr(self, "_seen_log_id", None)
        try:
            if not path.exists():
                if path.is_symlink():
                    return "it is a broken link"
                if seen_id is not None:
                    return "it was removed after the lift began"
                self._last_checked_stop_count = 0
                return None
            if not path.is_file():
                return "it is not a file"
            with self.log._lock():
                st = path.stat()
                if seen_id is not None:
                    cur_id = (st.st_dev, st.st_ino)
                    if cur_id != seen_id:
                        return "it was replaced after the lift began"
                    if st.st_size < seen_size:
                        return "it was shortened after the lift began"
                prev = GENESIS
                stop_count = 0
                offset = 0
                with path.open("rb") as fh:
                    for n, raw in enumerate(fh, start=1):
                        end_offset = offset + len(raw)
                        offset = end_offset
                        if not raw.strip():
                            continue
                        try:
                            entry = json.loads(raw.decode("utf-8"))
                        except (UnicodeDecodeError, json.JSONDecodeError):
                            return f"its hash chain does not verify (line {n}: not valid JSON)"
                        if not isinstance(entry, dict):
                            return f"its hash chain does not verify (line {n}: not a JSON object)"
                        claimed = entry.pop("hash", None)
                        if entry.get("prev") != prev:
                            return (
                                f"its hash chain does not verify "
                                f"(line {n}: chain broken (prev hash does not match line before))"
                            )
                        if hashlib.sha256(_canonical(entry)).hexdigest() != claimed:
                            return (
                                f"its hash chain does not verify "
                                f"(line {n}: content changed after it was written)"
                            )
                        if (self._same_agent_id(entry.get("agent_id"))
                                and entry.get("event") == "stop"
                                and (seen_size is None or end_offset <= seen_size)):
                            stop_count += 1
                        prev = claimed
                with path.open("ab"):  # the lift entry must be writable
                    pass
                self._last_checked_stop_count = stop_count
            return None
        except Exception as exc:
            return f"it cannot be read or written ({exc.__class__.__name__})"

    def _count_agent_stops_unlocked(self) -> int:
        if not self.log.path.exists():
            return 0
        return sum(
            1 for e in self.log.entries()
            if self._same_agent_id(e.get("agent_id")) and e.get("event") == "stop"
        )

    def _count_agent_stops(self) -> int:
        if not self.log.path.exists():
            return 0
        with self.log._lock():
            return self._count_agent_stops_unlocked()

    def _append_lift_entry(
        self,
        by: str,
        reason: str,
        lift_id: Optional[str] = None,
        *,
        force_superseded: bool = False,
        prior_kill_state: Optional[dict] = None,
        seen_stop_count: Optional[int] = None,
    ) -> bool:
        """Under the log lock, check for any surviving stop marker or any newer
        stop entry appended to the log since lift() started, and append either
        'lift_superseded' or 'lift'. Returns True if superseded by a newer stop,
        False if lifted."""
        with self.log._lock():
            try:
                remaining = self._list_hold_markers()
                log_stop_arrived = (
                    seen_stop_count is not None
                    and self._count_agent_stops_unlocked() > seen_stop_count
                )
            except BaseException:
                self._rollback_kill_file(prior_kill_state)
                raise
            if force_superseded or remaining or log_stop_arrived:
                if remaining:
                    self._restore_kill_file_from_markers(remaining)
                else:
                    self._rollback_kill_file(prior_kill_state)
                self.log.append({
                    "event": "lift_superseded",
                    "agent_id": self.agent_id,
                    "by": by,
                    "reason": reason,
                    "detail": "newer stop arrived during lift; agent stays stopped",
                })
                return True
            entry = {
                "event": "lift",
                "agent_id": self.agent_id,
                "by": by,
                "reason": reason,
            }
            if lift_id is not None:
                entry["lift_id"] = lift_id
            try:
                self.log.append(entry)
            except BaseException as exc:
                self._rollback_kill_file(prior_kill_state)
                if isinstance(exc, Exception):
                    raise RuntimeError(
                        f"the stop was not lifted: could not write the lift to {self.log.path} "
                        f"({exc.__class__.__name__}: {exc}). The agent stays stopped. "
                        "Fix the log or disk issue, then lift again."
                    ) from exc
                raise
            return False

    def lift(self, by: str, reason: str = "", owner_key: Optional[str] = None) -> bool:
        """Only the named stop owner can lift the stop.

        Returns True if the stop was lifted, or False if a newer stop arrived
        during the lift (in which case the agent stays stopped and the log
        records 'lift_superseded').

        If the guard's log is damaged (its chain does not verify, it cannot
        be read or written, or it is not a file), the lift is refused with
        RuntimeError before anything is written, because a damaged log keeps
        the agent stopped. To recover, the owner keeps the damaged log as
        evidence, puts back a good copy of the log, and lifts again."""
        if by != self.stop_owner:
            self.log.append({"event": "lift_refused", "agent_id": self.agent_id, "by": by,
                             "reason": "only the stop owner can lift"})
            raise PermissionError(f"only the stop owner ({self.stop_owner}) can lift the stop")
        if self.owner_key_sha256 is not None:
            given = hashlib.sha256((owner_key or "").encode()).hexdigest()
            if not hmac.compare_digest(given, self.owner_key_sha256):
                self.log.append({"event": "lift_refused", "agent_id": self.agent_id, "by": by,
                                 "reason": "owner key did not match"})
                raise PermissionError("owner key did not match")
        with self._switch_lock():
            # 1a. Record the log's byte size and identity via a single stat (no
            #     parsing), then immediately snapshot the stop markers. This
            #     snapshot is where the lift begins: any stop still running here
            #     or started after it cannot be wiped by this lift.
            try:
                _st = self.log.path.stat()
                self._seen_log_size = _st.st_size
                self._seen_log_id = (_st.st_dev, _st.st_ino)
            except FileNotFoundError:
                self._seen_log_size = 0
                self._seen_log_id = None
            except OSError:
                self._seen_log_size = None
                self._seen_log_id = None
            seen_markers = self._list_hold_markers()
            # 1b. Verify the log and count this agent's stops in complete lines
            #     ending at or before _seen_log_size in one pass. A damaged,
            #     shortened, replaced or removed log refuses with nothing changed.
            self._last_checked_stop_count = None
            try:
                problem = self._log_problem()
            finally:
                self._seen_log_size = None
                self._seen_log_id = None
            if problem is not None:
                raise RuntimeError(
                    f"the stop was not lifted: the guard log {self.log.path} is damaged because {problem}. "
                    "The agent stays stopped, and nothing was changed. To recover, copy the damaged log "
                    "somewhere safe as evidence, put back a good copy of the log from before the damage, "
                    "then lift again.")
            seen_stop_count = (
                self._last_checked_stop_count
                if self._last_checked_stop_count is not None
                else self._count_agent_stops()
            )
            # 2. Refuse directory markers before changing any file so no partial
            #    state change occurs and the owner gets a clear recovery step.
            for marker in sorted(seen_markers, key=lambda p: p.name):
                try:
                    st = marker.lstat()
                except FileNotFoundError:
                    continue
                if stat.S_ISDIR(st.st_mode):
                    raise IsADirectoryError(
                        errno.EISDIR,
                        f"the stop was not lifted: stop marker {marker} is a directory, not a file. "
                        "The agent stays stopped, and nothing was changed. Inspect and remove that "
                        "directory, then lift again.",
                        str(marker),
                    )
            prior_kill_state = self._read_prior_kill_state()
            # 3. If the stop is held only by markers (no killed: True in kill.json),
            #    persist killed: True in kill.json before removing markers so there
            #    is no moment where the agent reads as allowed if unlink fails.
            if seen_markers:
                self._restore_kill_file_from_markers(seen_markers)
            # 4. Remove only the exact markers snapshotted in step 1.
            #    Any error here leaves kill.json stopped and the log untouched.
            for marker in seen_markers:
                self._unlink_marker(marker)
            # 5. Check for any newer marker created after step 1 before writing
            #    kill.json. If one arrived, keep the stop and log lift_superseded.
            remaining = self._list_hold_markers()
            if remaining:
                self._append_lift_entry(
                    by, reason, force_superseded=True,
                    prior_kill_state=prior_kill_state, seen_stop_count=seen_stop_count,
                )
                return False
            # 6. Write kill.json with killed: False and a unique lift_id before
            #    appending "lift" to the log. Until that lift_id is recorded in
            #    the log, guard() and is_killed() still treat the agent as stopped.
            #    If this write fails or crashes, no "lift" is in the log.
            lift_id = uuid.uuid4().hex
            try:
                self._write_kill_file({
                    "killed": False,
                    "lifted_by": by,
                    "reason": reason,
                    "ts": time.time(),
                    "lift_id": lift_id,
                })
            except PermissionError as exc:
                if os.name == "nt":
                    raise PermissionError(
                        errno.EACCES,
                        f"the stop was not lifted: could not replace kill file {self.kill_file} "
                        "(another program may have it open, or it is read-only). "
                        "The agent stays stopped. Close the program or fix permissions, then lift again.",
                        str(self.kill_file),
                    ) from exc
                raise
            # 7. Under the log lock, re-check for any marker or stop log entry that
            #    arrived since step 1 and append either "lift_superseded" or "lift".
            superseded = self._append_lift_entry(
                by, reason, lift_id=lift_id,
                prior_kill_state=prior_kill_state, seen_stop_count=seen_stop_count,
            )
            if superseded:
                return False
            # 8. Final check in case a stop arrived right after the log lock
            #    was released (its own "stop" will follow our "lift").
            remaining = self._list_hold_markers()
            if remaining:
                self._restore_kill_file_from_markers(remaining)
                return False
            return True

    # ---- the gate ----
    def _decide(self, action: str, payload: Any, session: str) -> tuple[bool, str, str]:
        state = self._kill_state()
        if state.get("killed"):
            return False, "stopped", f"stopped by {state.get('by', 'unknown')}: {state.get('reason', '')}".strip()
        if action not in self.policy.allow:
            return False, "not_allowed", f"'{action}' is not on the allowlist for {self.agent_id}"
        if action in self.policy.require_approval:
            if self.approver is None:
                return False, "no_approver", f"'{action}' needs approval and no approver is set"
            try:
                ok = self.approver(action, payload, session) is True
            except Exception as exc:  # approver crashed: no
                return False, "approval_error", f"approver failed: {exc.__class__.__name__}"
            if not ok:
                return False, "approval_denied", f"'{action}' was not approved"
            return True, "approved", f"'{action}' approved"
        return True, "allowed", f"'{action}' is on the allowlist"

    def guard(self, action: str, payload: Any = None, session: str = "", *,
              worst_case_cost: Any = None) -> Decision:
        """Decide before the action. With a cost cap set, pass the step's
        worst-case cost as worst_case_cost. On a yes, the returned Decision
        carries a reservation_id; pass it to settle() with the actual cost
        once the step finishes. The cap and the cost come from code, never
        from the payload.

        The stop, allowlist and approval checks run before the spend lock is
        taken, so a slow approval does not hold up other steps. If every
        check said yes, the stop is read again right before the yes is
        recorded, so a stop pulled while approval was pending is refused."""
        try:
            allowed, code, reason = self._decide(action, payload, session)
        except Exception as exc:
            allowed, code, reason = False, "guard_error", f"guard failed closed: {exc.__class__.__name__}"
        if self.cost_cap is None or not allowed:
            # No cap, or already refused: no spend lock needed, nothing can be held.
            return self._guard(action, payload, session, worst_case_cost, decided=(allowed, code, reason))
        try:
            with self.costs.locked():
                return self._guard(action, payload, session, worst_case_cost, decided=(allowed, code, reason))
        except Exception as exc:
            # Could not take the spend lock: refuse, and hold nothing.
            return self._cost_lock_failed(action, payload, session, exc)

    def _recheck_stop(self) -> Optional[tuple[str, str]]:
        state = self._kill_state()
        if state.get("killed"):
            return "stopped", f"stopped by {state.get('by', 'unknown')}: {state.get('reason', '')}".strip()
        return None

    def _guard(self, action: str, payload: Any, session: str, worst_case_cost: Any = None,
               decided: Optional[tuple[bool, str, str]] = None) -> Decision:
        cost_info: Optional[dict] = None
        reserved_id: Optional[str] = None
        if decided is None:
            try:
                decided = self._decide(action, payload, session)
            except Exception as exc:
                decided = (False, "guard_error", f"guard failed closed: {exc.__class__.__name__}")
        allowed, code, reason = decided
        # The cost check runs only after every other check said yes, so a pulled
        # stop, a missing allow or a denied approval still refuses first.
        if self.cost_cap is not None and allowed:
            allowed, code, cost_reason, cost_info, reserved_id = self._check_cost(action, worst_case_cost)
            if not allowed:
                reason = cost_reason
        # Read the stop again right before the yes is recorded. A stop pulled
        # while approval was pending, or while waiting for the spend lock, wins.
        if allowed:
            stopped = self._recheck_stop()
            if stopped is not None:
                allowed, (code, reason) = False, stopped
                if reserved_id is not None:
                    try:
                        self.costs.release(reserved_id)
                    except Exception:
                        pass  # worst case: the hold stays, which fails closed
                    reserved_id = None
                    if cost_info is not None:
                        cost_info.pop("reservation_id", None)
        entry_body = {
            "event": "decision", "agent_id": self.agent_id, "action": action,
            "allowed": allowed, "code": code, "reason": reason, "session": session,
            "payload_sha256": payload_digest(payload), "stop_owner": self.stop_owner,
        }
        if cost_info is not None:
            entry_body["cost"] = cost_info
            if not allowed and code != "stopped":
                # A cap hit is the system failing to stay inside its budget,
                # not the agent being careful.
                entry_body["system_failure"] = True
        try:
            entry = self.log.append(entry_body)
            entry_hash = entry["hash"]
        except Exception:
            allowed, code, reason, entry_hash = False, "log_error", "evidence log could not be written; no record, no action", None
            if reserved_id is not None:
                try:
                    self.costs.release(reserved_id)
                except Exception:
                    pass
                reserved_id = None
        if not allowed:
            reserved_id = None
        return Decision(allowed, code, reason, action, self.agent_id, self.stop_owner, entry_hash, reserved_id)

    def _cost_lock_failed(self, action: str, payload: Any, session: str, exc: Exception) -> Decision:
        code = "cost_state_error"
        reason = f"could not lock the spend state ({exc.__class__.__name__}); refusing while a cost cap is set"
        entry_hash = None
        try:
            entry_hash = self.log.append({
                "event": "decision", "agent_id": self.agent_id, "action": action,
                "allowed": False, "code": code, "reason": reason, "session": session,
                "payload_sha256": payload_digest(payload), "stop_owner": self.stop_owner,
                "cost": {"cap": fmt(self.cost_cap)}, "system_failure": True,
            })["hash"]
        except Exception:
            code, reason = "log_error", "evidence log could not be written; no record, no action"
        return Decision(False, code, reason, action, self.agent_id, self.stop_owner, entry_hash)

    def _check_cost(self, action: str, worst_case_cost: Any):
        cap = self.cost_cap
        info: dict = {"cap": fmt(cap)}
        try:
            state = self.costs.load()
        except CostStateCorrupt as exc:
            info["problem"] = str(exc)
            return False, "cost_state_corrupt", "spend state is unreadable; refusing while a cost cap is set", info, None
        spent, reserved = state["spent"], self.costs.reserved(state)
        info.update({"spent": fmt(spent), "reserved": fmt(reserved)})
        if worst_case_cost is None:
            return False, "cost_missing", f"'{action}' gave no worst-case cost and a cost cap is set", info, None
        worst = to_amount(worst_case_cost)
        worst_text = None
        if worst is not None:
            try:
                worst_text = fmt(worst)
            except (OverflowError, ValueError, ArithmeticError):
                worst = None  # too large to write down or add up: not usable
                too_large = True
            else:
                too_large = False
        else:
            too_large = False
        if worst is None:
            if too_large:
                info["worst_case"] = f"{worst_case_cost.__class__.__name__} too large to record"
                return (False, "cost_invalid",
                        f"'{action}' gave a worst-case cost that is too large to record", info, None)
            info["worst_case"] = repr(worst_case_cost)[:80]
            return (False, "cost_invalid",
                    f"'{action}' gave a worst-case cost that is not a finite number of zero or more", info, None)
        info["worst_case"] = worst_text
        try:
            total = spent + reserved + worst
            total_text = fmt(total)
        except (OverflowError, ValueError, ArithmeticError):
            info["worst_case"] = f"{worst_case_cost.__class__.__name__} too large to record"
            return (False, "cost_invalid",
                    f"'{action}' gave a worst-case cost that is too large to record", info, None)
        info["total_if_allowed"] = total_text
        if total > cap:
            return (False, "cost_cap_exceeded",
                    f"'{action}' could cost up to {fmt(worst)}; spent {fmt(spent)} + reserved {fmt(reserved)} "
                    f"+ {fmt(worst)} = {fmt(total)} is over the cap of {fmt(cap)}", info, None)
        try:
            rid = self.costs.reserve(state, action, worst)
            self.costs.save(state)
        except Exception as exc:
            info["problem"] = exc.__class__.__name__
            return False, "cost_state_error", "could not record the reservation; refusing", info, None
        info["reservation_id"] = rid
        return True, "allowed", f"'{action}' is on the allowlist and within the cost cap", info, rid

    # ---- settling a held worst case to the actual cost ----
    def settle(self, reservation: "Decision | str", actual_cost: Any, *, _release: bool = False) -> Decision:
        """Replace a held worst case with the step's actual cost.

        reservation is the Decision from guard() or its reservation_id.
        Settling twice, or settling an unknown id, changes nothing.
        If the actual cost is above the estimate, it is recorded in full, and
        later steps are refused if spent + reserved is over the cap.
        An actual cost that is missing or not usable keeps the hold."""
        rid = reservation.reservation_id if isinstance(reservation, Decision) else reservation
        action = reservation.action if isinstance(reservation, Decision) else ""
        if self.cost_cap is None:
            return Decision(False, "no_cost_cap", "no cost cap is set; nothing to settle", action,
                            self.agent_id, self.stop_owner)
        try:
            with self.costs.locked():
                return self._settle(rid, actual_cost, action, release=_release)
        except Exception as exc:
            return Decision(False, "cost_state_error",
                            f"could not settle ({exc.__class__.__name__}); check cost_status() before retrying",
                            action, self.agent_id, self.stop_owner,
                            reservation_id=rid if isinstance(rid, str) else None)

    def _settle(self, rid: Any, actual_cost: Any, action: str, release: bool = False) -> Decision:
        info: dict = {"cap": fmt(self.cost_cap), "reservation_id": rid if isinstance(rid, str) else None}
        ok = False
        try:
            state = self.costs.load()
        except CostStateCorrupt:
            state = None
            ok, code, reason = False, "cost_state_corrupt", "spend state is unreadable; the hold stays"
        if state is not None:
            actual = to_amount(actual_cost)
            if not isinstance(rid, str) or not rid:
                code, reason = "reservation_unknown", "no reservation id given; nothing changed"
            elif rid in state["closed"]:
                code, reason = "already_settled", "this reservation was already settled or released; nothing changed"
            elif rid not in state["reservations"]:
                code, reason = "reservation_unknown", "unknown reservation id; nothing changed"
            elif actual is None:
                code, reason = "actual_cost_invalid", "actual cost is missing or not a finite number of zero or more; the hold stays"
            else:
                hold = state["reservations"].pop(rid)
                action = action or hold["action"]
                state["spent"] += actual
                state["closed"][rid] = {"actual": actual, "action": hold["action"]}
                self.costs.save(state)
                ok, code = True, "settled"
                over_est = actual > hold["worst_case"]
                reason = (f"settled at {fmt(actual)} against a worst case of {fmt(hold['worst_case'])}"
                          + ("; actual cost was above the estimate" if over_est else ""))
                info.update({"worst_case": fmt(hold["worst_case"]), "actual": fmt(actual),
                             "above_estimate": over_est})
            if state is not None:
                info.update({"spent": fmt(state["spent"]), "reserved": fmt(self.costs.reserved(state))})
                info["over_cap"] = state["spent"] + self.costs.reserved(state) > self.cost_cap
        if release:
            if ok:
                code, reason = "released", "hold released; the step is known not to have spent anything"
                info["release_reason"] = "released by the caller; the step is known not to have spent anything"
            event_name = "cost_release"
        else:
            event_name = "cost_settle"
        event = {"event": event_name, "agent_id": self.agent_id, "action": action, "ok": ok,
                 "code": code, "reason": reason, "cost": info, "stop_owner": self.stop_owner}
        if info.get("over_cap"):
            event["system_failure"] = True
        entry_hash = None
        try:
            entry_hash = self.log.append(event)["hash"]
        except Exception:
            pass  # the settle is already saved in the spend state
        return Decision(ok, code, reason, action, self.agent_id, self.stop_owner, entry_hash,
                        rid if isinstance(rid, str) else None)

    def release(self, reservation: "Decision | str") -> Decision:
        """Give back a hold for a step that is known not to have spent anything
        (for example, the tool refused before doing anything). Use it only when
        you know that. If the step may have spent, leave the hold or settle it
        to the real cost. Counts as settling at zero, and is logged as a
        cost_release entry with the reservation id, the worst case and the
        release reason. Releasing twice changes nothing."""
        rid = reservation.reservation_id if isinstance(reservation, Decision) else reservation
        return self.settle(rid if rid is not None else "", 0, _release=True)

    def cost_status(self) -> dict:
        """Spent, reserved, cap and open holds. Raises CostStateCorrupt if unreadable."""
        with self.costs.locked():
            state = self.costs.load()
        return {"cap": self.cost_cap, "spent": state["spent"], "reserved": self.costs.reserved(state),
                "open_reservations": {rid: r["worst_case"] for rid, r in state["reservations"].items()}}

    def guarded(self, action: str, worst_case_cost: Any = None, actual_cost: Any = None,
                release_on_error: bool = False) -> Callable:
        """Decorator. The wrapped tool only runs on a yes; a no raises Stopped
        with a reason the agent can read (and repeat to a person).

        With a cost cap set, worst_case_cost is required: a number, or a
        function called with the tool's *args and **kwargs that returns one.
        Without it, every call is refused. After the tool returns, the hold is
        settled: to actual_cost(result) if given, otherwise to the worst case.
        If the tool raises, the hold stays unless release_on_error=True. Set
        release_on_error=True only when an error means the step spent nothing."""
        accounting = self.cost_cap is not None or worst_case_cost is not None or actual_cost is not None

        def wrap(fn: Callable) -> Callable:
            kind = _deferred_kind(fn) if accounting else None
            if kind is not None:
                raise TypeError(
                    f"guarded() cannot price {'an' if kind[0] in 'aeiou' else 'a'} {kind} function when cost "
                    "accounting applies, because calling it does not run its body, so the hold would be "
                    "settled before the work runs. Use guard() before the async work, then settle() "
                    "with the actual cost after it finishes.")

            @functools.wraps(fn)
            def inner(*args, **kwargs):
                worst = worst_case_cost
                if self.cost_cap is not None and callable(worst_case_cost):
                    try:
                        worst = worst_case_cost(*args, **kwargs)
                    except Exception:
                        worst = float("nan")  # not usable: refused as cost_invalid
                d = self.guard(action, {"args": args, "kwargs": kwargs}, worst_case_cost=worst)
                if not d.allowed:
                    raise Stopped(d)
                try:
                    result = fn(*args, **kwargs)
                except BaseException:
                    if release_on_error and d.reservation_id is not None:
                        self.release(d)
                    raise
                if accounting:
                    rkind = _deferred_result_kind(result)
                    if rkind is not None:
                        # The body has not run yet. Never settle or release here:
                        # the hold stays at the worst case.
                        _close_deferred(result)
                        raise TypeError(
                            f"'{action}' returned a {rkind}, so its work has not run yet and its cost "
                            "is not known. The hold stays at the worst case. guarded() does not support "
                            "async work: use guard() before it, then settle() with the actual cost "
                            "after it finishes.")
                if d.reservation_id is not None:
                    actual = worst
                    if actual_cost is not None:
                        try:
                            actual = actual_cost(result)
                        except Exception:
                            actual = None  # not usable: the hold stays
                    self.settle(d, actual)
                return result
            return inner
        return wrap

    def adk_before_tool_callback(self, worst_case_cost: Any = None):
        """Returns a Google ADK style before_tool_callback. Returning a dict
        skips the tool and hands the reason back to the model; None lets it run.

        With a cost cap set, worst_case_cost is required: a number, a dict of
        tool name to number, or a function (tool_name, args) that returns one.
        Without it, every call is refused. On a yes, the reservation id is put
        in tool_context.state["stop_authority_reservation_id"] when the context
        has a state mapping, so an after-tool callback can settle it. If the
        context has a function_call_id, the id is also stored under that call's
        own key, "stop_authority_reservation_id:<function_call_id>", so parallel
        tool calls that share one state do not lose each other's ids. If the id
        cannot be stored, the hold stays open and still counts against the cap.
        If the step is never settled, its hold stays."""
        def lookup(name, args):
            w = worst_case_cost
            if isinstance(w, dict):
                return w.get(name)
            if callable(w):
                try:
                    return w(name, args)
                except Exception:
                    return float("nan")
            return w

        def callback(tool, args, tool_context=None):
            name = getattr(tool, "name", str(tool))
            worst = lookup(name, args) if self.cost_cap is not None else None
            d = self.guard(name, args, worst_case_cost=worst)
            if not d.allowed:
                return {"status": "refused", "code": d.code, "reason": d.reason}
            if d.reservation_id is not None:
                _store_reservation(tool_context, d.reservation_id)
            return None
        return callback

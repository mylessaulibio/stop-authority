"""Pre-call cost cap: price the worst case before the step runs.

With a cap set, a step must say its worst-case cost up front. The guard
refuses it before it runs if spent + reserved + worst case would go over
the cap. The worst case is held (reserved) until the caller settles the
step with its actual cost. A step that never settles, or crashes, keeps
its hold, so an unknown outcome counts against the cap.

Spend state lives in a file in state_dir, guarded by a lock file, so
threads and processes that share state_dir see one budget, and it
survives a restart. Standard library only. Locking uses msvcrt on
Windows and fcntl elsewhere.
"""
from __future__ import annotations

import json
import math
import os
import threading
import time
import uuid
from contextlib import contextmanager
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Optional

if os.name == "nt":  # pragma: no cover - Windows path, not run in tests
    import msvcrt
else:
    import fcntl

STATE_VERSION = 1
_LOCK_TIMEOUT_S = 30.0

_registry_guard = threading.Lock()
_thread_locks: dict[str, threading.RLock] = {}
_held = threading.local()


class CostStateCorrupt(Exception):
    """The spend state file exists but cannot be trusted."""


def to_amount(value: Any) -> Optional[Decimal]:
    """A finite, non-negative Decimal, or None if the value is not a usable cost.
    Bools, None, strings, NaN, infinities and negatives are not usable."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, Decimal):
        d = value
    elif isinstance(value, int):
        d = Decimal(value)
    elif isinstance(value, float):
        if not math.isfinite(value):
            return None
        d = Decimal(repr(value))
    else:
        return None
    if not d.is_finite() or d < 0:
        return None
    return d


def fmt(d: Optional[Decimal]) -> Optional[str]:
    return None if d is None else format(d, "f")


def _thread_lock(key: str) -> threading.RLock:
    with _registry_guard:
        lock = _thread_locks.get(key)
        if lock is None:
            lock = _thread_locks[key] = threading.RLock()
        return lock


def _lock_file(fh) -> None:
    deadline = time.monotonic() + _LOCK_TIMEOUT_S
    while True:
        try:
            if os.name == "nt":  # pragma: no cover
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except OSError:
            if time.monotonic() > deadline:
                raise TimeoutError("could not lock the cost state in time")
            time.sleep(0.005)


def _unlock_file(fh) -> None:
    if os.name == "nt":  # pragma: no cover
        fh.seek(0)
        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
    else:
        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


class CostLedger:
    def __init__(self, state_dir: str | os.PathLike, agent_id: str):
        self.dir = Path(state_dir)
        self.path = self.dir / f"{agent_id}.cost.json"
        self.lock_path = self.dir / f"{agent_id}.cost.lock"
        self._key = str(self.lock_path.resolve())

    @contextmanager
    def locked(self):
        """Exclusive across threads (RLock, re-entrant) and processes (file lock)."""
        tlock = _thread_lock(self._key)
        with tlock:
            depth = getattr(_held, "depth", {})
            if depth.get(self._key):
                depth[self._key] += 1
                try:
                    yield
                finally:
                    depth[self._key] -= 1
                return
            self.dir.mkdir(parents=True, exist_ok=True)
            fh = open(self.lock_path, "a+b")
            try:
                if os.name == "nt" and os.fstat(fh.fileno()).st_size == 0:  # pragma: no cover
                    fh.write(b"\0")
                    fh.flush()
                _lock_file(fh)
                depth[self._key] = 1
                _held.depth = depth
                try:
                    yield
                finally:
                    depth[self._key] = 0
                    _unlock_file(fh)
            finally:
                fh.close()

    # ---- state (call only while locked) ----
    def load(self) -> dict:
        if not self.path.exists():
            return {"spent": Decimal(0), "reservations": {}, "closed": {}}
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict) or raw.get("version") != STATE_VERSION:
                raise ValueError("bad shape")
            spent = Decimal(raw["spent"])
            if not spent.is_finite() or spent < 0:
                raise ValueError("bad spent")
            reservations = {}
            for rid, r in raw["reservations"].items():
                w = Decimal(r["worst_case"])
                if not isinstance(rid, str) or not w.is_finite() or w < 0:
                    raise ValueError("bad reservation")
                reservations[rid] = {"worst_case": w, "action": str(r.get("action", "")),
                                     "ts": r.get("ts")}
            closed = {}
            for rid, c in raw.get("closed", {}).items():
                a = Decimal(c["actual"])
                if not isinstance(rid, str) or not a.is_finite() or a < 0:
                    raise ValueError("bad closed record")
                closed[rid] = {"actual": a, "action": str(c.get("action", ""))}
            return {"spent": spent, "reservations": reservations, "closed": closed}
        except (ValueError, KeyError, TypeError, AttributeError, InvalidOperation, OSError,
                UnicodeDecodeError) as exc:
            raise CostStateCorrupt(f"spend state unreadable: {exc.__class__.__name__}") from None

    def save(self, state: dict) -> None:
        data = {
            "version": STATE_VERSION,
            "spent": fmt(state["spent"]),
            "reservations": {rid: {"worst_case": fmt(r["worst_case"]), "action": r["action"], "ts": r["ts"]}
                             for rid, r in state["reservations"].items()},
            "closed": {rid: {"actual": fmt(c["actual"]), "action": c["action"]}
                       for rid, c in state["closed"].items()},
        }
        tmp = self.path.with_name(f"{self.path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.path)

    @staticmethod
    def reserved(state: dict) -> Decimal:
        return sum((r["worst_case"] for r in state["reservations"].values()), Decimal(0))

    def reserve(self, state: dict, action: str, worst: Decimal) -> str:
        rid = uuid.uuid4().hex
        state["reservations"][rid] = {"worst_case": worst, "action": action, "ts": time.time()}
        return rid

    def release(self, rid: str) -> None:
        """Drop a hold that was never handed out (the decision was refused or not logged)."""
        with self.locked():
            state = self.load()
            if rid in state["reservations"]:
                del state["reservations"][rid]
                self.save(state)

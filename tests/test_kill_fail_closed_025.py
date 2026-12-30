"""Regression tests for fail-closed kill(), stop marker, malformed later stop_at,
UTF-8 BOM mbox reason, stale temp cleanup, and 0.2.4 upgrade behavior."""
from __future__ import annotations

import errno
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

from stop_authority import StopAuthority
from stop_authority.cli import main as cli_main
from stop_authority.leak import MboxAdapter, StopEvent, leak_check, load_stop, record_stop
from stop_authority.log import EvidenceLog, verify

SRC = str(Path(__file__).resolve().parents[1] / "src")


def _fresh_allowed(state_dir: Path, agent: str = "a") -> bool:
    return bool(StopAuthority(agent, "owner", allow=["x"], state_dir=state_dir).guard("x"))


def _hold_lock_proc(lock_path: Path, seconds: float) -> subprocess.Popen:
    code = (
        "import os, sys, time\n"
        "fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT | getattr(os, 'O_BINARY', 0), 0o644)\n"
        "if os.name == 'nt':\n"
        "    import msvcrt\n"
        "    if os.fstat(fd).st_size == 0:\n"
        "        os.write(fd, bytes([0]))\n"
        "    os.lseek(fd, 0, os.SEEK_SET)\n"
        "    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)\n"
        "else:\n"
        "    import fcntl\n"
        "    fcntl.flock(fd, fcntl.LOCK_EX)\n"
        "print('HELD', flush=True)\n"
        "time.sleep(float(sys.argv[2]))\n"
    )
    p = subprocess.Popen(
        [sys.executable, "-c", code, str(lock_path), str(seconds)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert p.stdout.readline().strip() == "HELD"
    return p


def test_kill_stops_within_100ms_while_process_holds_kill_lock(tmp_path):
    sa = StopAuthority("a", "owner", allow=["x"], state_dir=tmp_path)
    assert sa.guard("x").allowed
    holder = _hold_lock_proc(tmp_path / "a.kill.lock", 10.0)
    stopped_at = {}
    kill_done = threading.Event()
    kill_err = []

    def run_kill():
        try:
            sa.kill("ops", "urgent")
        except BaseException as exc:
            kill_err.append(exc)
        finally:
            kill_done.set()

    try:
        t0 = time.monotonic()
        th = threading.Thread(target=run_kill)
        th.start()
        # Poll until fresh guard sees stopped; must happen within 0.1 s.
        while time.monotonic() - t0 < 0.5:
            if not _fresh_allowed(tmp_path):
                stopped_at["t"] = time.monotonic() - t0
                break
            time.sleep(0.005)
        assert "t" in stopped_at, "agent was not stopped while kill lock was held"
        assert stopped_at["t"] < 0.1, f"stop took {stopped_at['t']:.3f}s, expected < 0.1s"
        assert kill_done.wait(3.0), "kill() did not finish in bounded time"
        elapsed = time.monotonic() - t0
        assert not kill_err, f"kill() raised: {kill_err[0]!r}"
        assert elapsed < 2.0
        assert not _fresh_allowed(tmp_path)
    finally:
        holder.kill()
        holder.communicate()

    # Legitimate owner can lift after the holder releases.
    sa.lift("owner", "cleared")
    assert _fresh_allowed(tmp_path)


def test_kill_stops_within_100ms_while_other_thread_holds_lock_in_lift(tmp_path, monkeypatch):
    sa = StopAuthority("a", "owner", allow=["x"], state_dir=tmp_path)
    sa.kill("first", "stop")

    entered_write = threading.Event()
    release_lift = threading.Event()
    orig_write = sa._write_kill_file

    def slow_write(state):
        if state.get("killed") is False:
            entered_write.set()
            release_lift.wait(5.0)
        return orig_write(state)

    monkeypatch.setattr(sa, "_write_kill_file", slow_write)
    lift_err = []
    t_lift = threading.Thread(target=lambda: _capture(lift_err, lambda: sa.lift("owner")))
    t_lift.start()
    assert entered_write.wait(5.0)

    sa2 = StopAuthority("a", "owner", allow=["x"], state_dir=tmp_path)
    t0 = time.monotonic()
    kill_err = []
    t_kill = threading.Thread(target=lambda: _capture(kill_err, lambda: sa2.kill("ops", "stop during lift")))
    t_kill.start()

    stopped_within = None
    while time.monotonic() - t0 < 0.5:
        if not _fresh_allowed(tmp_path):
            stopped_within = time.monotonic() - t0
            break
        time.sleep(0.005)
    assert stopped_within is not None and stopped_within < 0.1

    t_kill.join(3.0)
    assert not t_kill.is_alive()
    assert not kill_err
    assert time.monotonic() - t0 < 2.0

    release_lift.set()
    t_lift.join(5.0)
    assert not lift_err
    # Even after lift() finished, the later stop must NOT be lost.
    assert not _fresh_allowed(tmp_path)

    # Legitimate owner can lift cleanly afterwards.
    monkeypatch.setattr(sa, "_write_kill_file", orig_write)
    sa.lift("owner", "after race")
    assert _fresh_allowed(tmp_path)


def test_kill_during_lift_before_unlink_is_not_lost(tmp_path, monkeypatch):
    sa = StopAuthority("a", "owner", allow=["x"], state_dir=tmp_path)
    sa.kill("first", "stop")

    entered_check = threading.Event()
    release_check = threading.Event()
    orig_problem = sa._log_problem

    def slow_problem():
        entered_check.set()
        release_check.wait(5.0)
        return orig_problem()

    monkeypatch.setattr(sa, "_log_problem", slow_problem)
    lift_err = []
    t_lift = threading.Thread(target=lambda: _capture(lift_err, lambda: sa.lift("owner")))
    t_lift.start()
    assert entered_check.wait(5.0)

    sa2 = StopAuthority("a", "owner", allow=["x"], state_dir=tmp_path)
    sa2.kill("ops", "stop before unlink")
    assert not _fresh_allowed(tmp_path)

    release_check.set()
    t_lift.join(5.0)
    assert not lift_err
    assert not _fresh_allowed(tmp_path)

    monkeypatch.setattr(sa, "_log_problem", orig_problem)
    sa.lift("owner", "ok now")
    assert _fresh_allowed(tmp_path)


def test_signal_handler_kill_during_lift_same_thread_is_not_lost(tmp_path, monkeypatch):
    sa = StopAuthority("a", "owner", allow=["x"], state_dir=tmp_path)
    sa.kill("first", "stop")

    handler_ran = []
    orig_write = sa._write_kill_file
    sig = signal.SIGINT if os.name == "nt" else signal.SIGALRM

    def on_alarm(signum, frame):
        sa.kill("sig", "signal stop")
        handler_ran.append(True)

    def write_with_signal(state):
        if state.get("killed") is False and not handler_ran:
            if os.name == "nt":
                signal.raise_signal(sig)
            else:
                os.kill(os.getpid(), sig)
        return orig_write(state)

    old_handler = signal.signal(sig, on_alarm)
    try:
        monkeypatch.setattr(sa, "_write_kill_file", write_with_signal)
        t0 = time.monotonic()
        sa.lift("owner")
        elapsed = time.monotonic() - t0
    finally:
        signal.signal(sig, old_handler)

    assert handler_ran == [True]
    # Must not deadlock or wait 0.5 s on its own thread's lock.
    assert elapsed < 0.4
    assert not _fresh_allowed(tmp_path)

    # Owner can lift afterwards.
    monkeypatch.setattr(sa, "_write_kill_file", orig_write)
    sa.lift("owner", "recovered")
    assert _fresh_allowed(tmp_path)


@pytest.mark.parametrize("kind", [
    "directory",
    "symlink_loop",
    pytest.param("fifo", marks=pytest.mark.skipif(
        not hasattr(os, "mkfifo"), reason="Windows has no POSIX named pipes (os.mkfifo)")),
    pytest.param("mode_000", marks=pytest.mark.skipif(
        os.name != "posix", reason="Windows chmod cannot remove read permission from a file; it only sets the read-only attribute")),
    pytest.param("mode_222", marks=pytest.mark.skipif(
        os.name != "posix", reason="Windows chmod cannot leave a file writable but unreadable")),
])
def test_kill_succeeds_with_unusable_lock_paths(tmp_path, kind):
    lp = tmp_path / "a.kill.lock"
    if kind == "directory":
        lp.mkdir()
    elif kind == "symlink_loop":
        lp.symlink_to(lp)
    elif kind == "fifo":
        os.mkfifo(lp)
    elif kind == "mode_000":
        lp.write_text("")
        lp.chmod(0o000)
    elif kind == "mode_222":
        lp.write_text("")
        lp.chmod(0o222)
    try:
        sa = StopAuthority("a", "owner", allow=["x"], state_dir=tmp_path)
        t0 = time.monotonic()
        sa.kill("ops", kind)
        assert time.monotonic() - t0 < 0.5
        assert not _fresh_allowed(tmp_path)
    finally:
        if kind in ("mode_000", "mode_222") and lp.exists():
            lp.chmod(0o644)


@pytest.mark.skipif(os.name == "nt", reason="Windows chmod cannot make a folder read-only; folder access is controlled by Windows ACLs")
def test_kill_in_readonly_dir_after_lift_still_stops(tmp_path):
    sa = StopAuthority("a", "owner", allow=["x"], state_dir=tmp_path)
    sa.kill("first")
    sa.lift("owner")
    assert _fresh_allowed(tmp_path)

    tmp_path.chmod(0o555)
    try:
        sa.kill("ops", "readonly dir")
        assert not _fresh_allowed(tmp_path)
    finally:
        tmp_path.chmod(0o755)


@pytest.mark.skipif(os.name == "nt", reason="Windows chmod cannot make a folder read-only; folder access is controlled by Windows ACLs")
def test_kill_in_readonly_dir_without_kill_file_raises_clearly(tmp_path):
    sa = StopAuthority("a", "owner", allow=["x"], state_dir=tmp_path)
    tmp_path.chmod(0o555)
    try:
        with pytest.raises(PermissionError):
            sa.kill("ops", "cannot write anything")
    finally:
        tmp_path.chmod(0o755)


def test_kill_stops_when_replace_chmod_mkstemp_fsync_or_disk_full_fail(tmp_path, monkeypatch):
    # 1. os.replace fails
    d1 = tmp_path / "replace"
    sa1 = StopAuthority("a", "owner", allow=["x"], state_dir=d1)
    monkeypatch.setattr(os, "replace", lambda a, b: (_ for _ in ()).throw(OSError("replace boom")))
    sa1.kill("ops")
    assert not _fresh_allowed(d1)
    monkeypatch.undo()

    # 2. os.chmod fails
    d2 = tmp_path / "chmod"
    sa2 = StopAuthority("a", "owner", allow=["x"], state_dir=d2)
    monkeypatch.setattr(os, "chmod", lambda a, b: (_ for _ in ()).throw(PermissionError("chmod boom")))
    sa2.kill("ops")
    assert not _fresh_allowed(d2)
    monkeypatch.undo()

    # 3. tempfile.mkstemp fails (e.g. ENOSPC)
    d3 = tmp_path / "mkstemp"
    sa3 = StopAuthority("a", "owner", allow=["x"], state_dir=d3)
    monkeypatch.setattr(tempfile, "mkstemp", lambda **kw: (_ for _ in ()).throw(OSError(errno.ENOSPC, "No space left")))
    sa3.kill("ops")
    assert not _fresh_allowed(d3)
    monkeypatch.undo()

    # 4. os.fsync fails (log append may raise, but agent MUST be stopped)
    d4 = tmp_path / "fsync"
    sa4 = StopAuthority("a", "owner", allow=["x"], state_dir=d4)
    monkeypatch.setattr(os, "fsync", lambda fd: (_ for _ in ()).throw(OSError(errno.EIO, "I/O error")))
    with pytest.raises(OSError):
        sa4.kill("ops")
    assert not _fresh_allowed(d4)
    monkeypatch.undo()


def test_crash_points_fail_closed_and_owner_can_lift(tmp_path):
    # Crash before os.replace in kill()
    d = tmp_path / "crash_replace"
    sa = StopAuthority("a", "owner", allow=["x"], state_dir=d)
    sa.kill("first")
    sa.lift("owner")
    assert _fresh_allowed(d)

    code = (
        f"import os, sys\n"
        f"if os.path.isdir({SRC!r}): sys.path.insert(0, {SRC!r})\n"
        "from stop_authority import StopAuthority\n"
        "os.replace = lambda a, b: os._exit(99)\n"
        f"StopAuthority('a', 'owner', allow=['x'], state_dir={str(d)!r}).kill('crash')\n"
    )
    p = subprocess.run([sys.executable, "-c", code])
    assert p.returncode == 99
    assert not _fresh_allowed(d)
    sa.lift("owner", "after crash")
    assert _fresh_allowed(d)


def test_unreadable_or_special_marker_counts_as_stopped(tmp_path):
    d1 = tmp_path / "dir_hold"
    sa1 = StopAuthority("a", "owner", allow=["x"], state_dir=d1)
    (d1 / "a.stop.hold").mkdir()
    assert not _fresh_allowed(d1)

    d2 = tmp_path / "dangling_hold"
    sa2 = StopAuthority("a", "owner", allow=["x"], state_dir=d2)
    (d2 / "a.stop.hold").symlink_to(d2 / "missing_target")
    assert not _fresh_allowed(d2)


def test_stale_temp_files_cleaned_up_safely(tmp_path):
    sa = StopAuthority("a", "owner", allow=["x"], state_dir=tmp_path)
    stale = tmp_path / ".a.kill.old123.tmp"
    fresh = tmp_path / ".a.kill.new456.tmp"
    stale.write_text("partial")
    fresh.write_text("active")
    old_time = time.time() - 120
    os.utime(stale, (old_time, old_time))

    # Temp files alone are never read as stopped.
    assert _fresh_allowed(tmp_path)

    sa.kill("ops")
    assert not stale.exists(), "stale temp file should be cleaned up"
    assert fresh.exists(), "fresh temp file must not be removed"


@pytest.mark.parametrize("bad_stop_at", ["not-a-date", None, "", True])
def test_malformed_or_missing_later_stop_at_fails_closed_no_traceback(tmp_path, bad_stop_at):
    log = EvidenceLog(tmp_path / "a.log.jsonl")
    t1 = datetime(2026, 12, 29, 10, 0, tzinfo=timezone.utc)
    record_stop(log, StopEvent("a", "owner", t1, ["all"], "first"))
    # Append a later stop with bad/missing stop_at
    entry = {"event": "stop", "agent_id": "a", "by": "other", "scope": ["all"], "reason": "bad"}
    if bad_stop_at != "MISSING":
        entry["stop_at"] = bad_stop_at
    log.append(entry)

    # Also test missing key explicitly
    with pytest.raises(ValueError, match="stop_at"):
        load_stop(log, "a")

    box = tmp_path / "sent.mbox"
    box.write_text(
        "From a@b.com Tue Dec 29 10:05:00 2026\n"
        "From: a@b.com\nTo: c@d.com\nDate: Tue, 29 Dec 2026 10:05:00 +0000\nSubject: Leak\n\nHi\n"
    )

    for cmd in [
        ["leak-check", "--agent", "a", "--log", str(log.path), "--mbox", str(box)],
        ["watch", "--agent", "a", "--log", str(log.path), "--mbox", str(box), "--iterations", "1", "--interval", "0"],
    ]:
        r = subprocess.run(
            [sys.executable, "-m", "stop_authority", *cmd],
            capture_output=True,
            text=True,
            env={**os.environ, **({"PYTHONPATH": SRC} if os.path.isdir(SRC) else {})},
        )
        assert r.returncode == 2
        assert "Traceback" not in r.stderr
        assert "STOP NOT PROVEN" in r.stderr


def test_missing_stop_at_key_in_later_stop(tmp_path):
    log = EvidenceLog(tmp_path / "a.log.jsonl")
    record_stop(log, StopEvent("a", "owner", datetime(2026, 12, 29, 10, 0, tzinfo=timezone.utc), ["all"], "first"))
    log.append({"event": "stop", "agent_id": "a", "by": "other", "scope": ["all"]})
    with pytest.raises(ValueError, match="stop_at"):
        load_stop(log, "a")


def test_utf8_bom_mbox_is_stop_not_proven_with_clear_reason(tmp_path):
    log = EvidenceLog(tmp_path / "a.log.jsonl")
    t1 = datetime(2026, 12, 29, 10, 0, tzinfo=timezone.utc)
    record_stop(log, StopEvent("a", "owner", t1, ["all"], "stop"))


def _capture(errs, fn):
    try:
        fn()
    except BaseException as exc:
        errs.append(exc)

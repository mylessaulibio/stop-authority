"""Regression tests for Windows portability and fail-closed fixes in 0.2.5."""
from __future__ import annotations

import errno
import json
import os
import stat
import threading
import time
import warnings
from pathlib import Path

import pytest

from stop_authority import StopAuthority
from stop_authority.blast import load_and_scan
from stop_authority.cli import main as cli_main
from stop_authority.costcap import CostLedger
from stop_authority.guard import _check_agent_id
from stop_authority.leak import EventLogAdapter
from stop_authority.locks import is_lock_contention, lock_file, win_retry_replace
from stop_authority.log import verify


# =====================================================================
# 1. Case-only agent IDs on case-insensitive vs case-sensitive filesystems
# =====================================================================

def test_case_only_agent_ids_unified_when_fs_case_insensitive(tmp_path):
    sd = tmp_path / "state"
    sd.mkdir()
    a = StopAuthority("Bot", "Owner", allow=["read"], state_dir=sd)
    b = StopAuthority("bot", "Owner", allow=["read"], state_dir=sd)

    if os.name != "nt" and not a._case_insensitive:
        # On case-sensitive Linux, verify isolation first, then test the
        # case-insensitive matching paths explicitly.
        a.kill("ops", "stop Bot")
        assert a.is_killed()
        assert not b.is_killed()
        assert b.guard("read").allowed
        a.lift("Owner")
        # Simulate case-insensitive matching (as active on Windows/macOS).
        a._case_insensitive = True
        b._case_insensitive = True
        # Point b at the same kill file and log as a (what a case-insensitive FS does).
        b.kill_file = a.kill_file
        b.log = a.log

    # Marker-only stop for Bot must stop bot too.
    a.kill("ops", "marker only")
    a.kill_file.unlink()
    a.log.path.unlink()
    assert a.is_killed()
    assert b.is_killed()
    assert not b.guard("read").allowed

    # Lifting via bot clears the shared state consistently for both.
    assert b.lift("Owner", "clear shared") is True
    assert not a.is_killed()
    assert not b.is_killed()
    assert a.guard("read").allowed
    assert b.guard("read").allowed

    # Uppercase hex in a marker suffix still does not match _is_hold_marker_name.
    assert not b._is_hold_marker_name("Bot.stop.hold.123-456-0123456789ABCDEF0123456789ABCDEF")
    assert b._is_hold_marker_name("Bot.stop.hold.123-456-0123456789abcdef0123456789abcdef")


def test_case_only_agent_ids_concurrent_stop_during_lift_not_lost(tmp_path, monkeypatch):
    sd = tmp_path / "state"
    sd.mkdir()
    a = StopAuthority("Bot", "Owner", allow=["read"], state_dir=sd)
    b = StopAuthority("bot", "Owner", allow=["read"], state_dir=sd)
    if not a._case_insensitive:
        a._case_insensitive = True
        b._case_insensitive = True
        b.kill_file = a.kill_file
        b.log = a.log

    a.kill("ops", "first")
    paused = threading.Event()
    resume = threading.Event()
    orig_wkf = b._write_kill_file

    def slow_wkf(state):
        if state.get("killed") is False:
            paused.set()
            resume.wait(5.0)
        return orig_wkf(state)

    monkeypatch.setattr(b, "_write_kill_file", slow_wkf)
    lift_res = []
    t = threading.Thread(target=lambda: lift_res.append(b.lift("Owner")))
    t.start()
    assert paused.wait(5.0)

    a.kill("ops", "second during lift")
    resume.set()
    t.join(5.0)

    assert lift_res == [False]
    assert a.is_killed()
    assert b.is_killed()
    assert not b.guard("read").allowed


# =====================================================================
# 2. Long paths / marker failure / kill-file failure fail-closed
# =====================================================================

def test_kill_falls_back_to_short_legacy_marker_when_unique_marker_fails(tmp_path, monkeypatch):
    sa = StopAuthority("a", "Owner", allow=["read"], state_dir=tmp_path)
    orig_open = os.open

    def fail_long_marker(path, flags, mode=0o777):
        if ".stop.hold." in str(path):
            raise FileNotFoundError(errno.ENOENT, "path too long", str(path))
        return orig_open(path, flags, mode)

    monkeypatch.setattr(os, "open", fail_long_marker)
    sa.kill("ops", "long path")
    monkeypatch.undo()

    assert (tmp_path / "a.stop.hold").exists()
    assert sa.is_killed()
    assert not sa.guard("read").allowed
    assert sa.lift("Owner") is True
    assert not sa.is_killed()


def test_kill_records_marker_and_log_even_when_both_kill_file_writes_fail(tmp_path, monkeypatch):
    sa = StopAuthority("a", "Owner", allow=["read"], state_dir=tmp_path)
    monkeypatch.setattr(sa, "_write_kill_file", lambda s: (_ for _ in ()).throw(PermissionError("kf1")))
    monkeypatch.setattr(sa, "_write_stop_in_place", lambda s: (_ for _ in ()).throw(PermissionError("kf2")))

    with pytest.raises(PermissionError, match="kf2"):
        sa.kill("ops", "both kf writes fail")

    assert len(sa._list_hold_markers()) >= 1
    events = [e.get("event") for e in sa.log.entries()]
    assert "stop" in events
    assert verify(sa.log.path)[0]
    assert sa.is_killed()
    assert not sa.guard("read").allowed


def test_marker_failure_during_concurrent_lift_cannot_clear_stop(tmp_path, monkeypatch):
    sa = StopAuthority("a", "Owner", allow=["read"], state_dir=tmp_path)
    sa.kill("ops", "initial")

    sa_kill = StopAuthority("a", "Owner", allow=["read"], state_dir=tmp_path)
    paused = threading.Event()
    resume = threading.Event()
    orig_wkf = sa._write_kill_file

    def paused_wkf(state):
        if state.get("killed") is False:
            paused.set()
            resume.wait(5.0)
        return orig_wkf(state)

    monkeypatch.setattr(sa, "_write_kill_file", paused_wkf)
    lift_res = []
    t_lift = threading.Thread(target=lambda: lift_res.append(sa.lift("Owner")))
    t_lift.start()
    assert paused.wait(5.0)

    orig_open = os.open

    def fail_all_markers(path, flags, mode=0o777):
        if ".stop.hold" in str(path):
            raise OSError(errno.ENAMETOOLONG, "path too long", str(path))
        return orig_open(path, flags, mode)

    monkeypatch.setattr(os, "open", fail_all_markers)
    with pytest.raises(RuntimeError, match="stop marker"):
        sa_kill.kill("ops", "concurrent no marker")
    monkeypatch.setattr(os, "open", orig_open)

    resume.set()
    t_lift.join(5.0)

    assert lift_res == [False]
    assert sa.is_killed()
    assert not sa.guard("read").allowed
    events = [e.get("event") for e in sa.log.entries()]
    assert "lift_superseded" in events
    assert "lift" not in events
    assert verify(sa.log.path)[0]


# =====================================================================
# 3. Files held open: bounded Windows retries in guard.py and costcap.py
# =====================================================================

def test_win_retry_replace_retries_and_succeeds(tmp_path, monkeypatch):
    src = tmp_path / "src.tmp"
    dst = tmp_path / "dst.json"
    src.write_text("new", encoding="utf-8")
    dst.write_text("old", encoding="utf-8")

    attempts = {"n": 0}
    orig_replace = os.replace

    def flaky_replace(a, b):
        attempts["n"] += 1
        if attempts["n"] < 4:
            raise PermissionError(errno.EACCES, "sharing violation")
        return orig_replace(a, b)

    monkeypatch.setattr(os, "name", "nt")
    monkeypatch.setattr(os, "replace", flaky_replace)
    win_retry_replace(src, dst, timeout=1.0)
    assert attempts["n"] == 4
    assert dst.read_text(encoding="utf-8") == "new"


def test_costcap_save_retries_replace_and_cleans_tmp_on_failure(tmp_path, monkeypatch):
    ledger = CostLedger(tmp_path, "bot")
    state = ledger.load()
    attempts = {"n": 0}
    orig_replace = os.replace

    def flaky_replace(a, b):
        attempts["n"] += 1
        if attempts["n"] < 3:
            raise PermissionError(errno.EACCES, "busy")
        return orig_replace(a, b)

    monkeypatch.setattr(os, "name", "nt")
    monkeypatch.setattr(os, "replace", flaky_replace)
    ledger.save(state)
    assert attempts["n"] == 3
    assert ledger.path.exists()

    # Permanent failure cleans up temp file.
    monkeypatch.setattr(os, "replace", lambda a, b: (_ for _ in ()).throw(OSError(errno.EIO, "io err")))
    with pytest.raises(OSError):
        ledger.save(state)
    leftovers = [p for p in tmp_path.iterdir() if p.name.endswith(".tmp")]
    assert leftovers == []


@pytest.mark.skipif(os.name != "nt", reason="Windows open-file sharing lock test runs natively on Windows")
def test_windows_open_file_bounded_retry_during_lift_and_fast_kill(tmp_path):
    sa = StopAuthority("a", "Owner", allow=["read"], state_dir=tmp_path)
    sa.kill("ops", "open test")

    # 1. Kill file held open for 0.2s then closed -> lift retries and succeeds.
    fh = open(sa.kill_file, "rb")
    threading.Timer(0.2, fh.close).start()
    t0 = time.monotonic()
    assert sa.lift("Owner") is True
    dt = time.monotonic() - t0
    assert 0.15 <= dt < 1.5
    assert not sa.is_killed()

    # 2. Marker held open past timeout -> lift raises clear PermissionError, agent stays stopped.
    sa.kill("ops", "open marker")
    marker = next(iter(sa._list_hold_markers()))
    with open(marker, "rb"):
        t0 = time.monotonic()
        with pytest.raises(PermissionError, match="agent stays stopped"):
            sa.lift("Owner")
        dt = time.monotonic() - t0
    assert 1.0 <= dt <= 3.0
    assert sa.is_killed()
    assert not sa.guard("read").allowed

    # 3. Holding kill.json open must NOT delay a stop taking effect.
    sa.lift("Owner")
    with open(sa.kill_file, "rb"):
        t0 = time.monotonic()
        try:
            sa.kill("ops", "fast stop")
        except PermissionError:
            pass
        assert sa.is_killed()
        assert time.monotonic() - t0 < 2.0


# =====================================================================
# 4. Read-only marker files on Windows
# =====================================================================

def test_readonly_marker_cleared_by_authorized_lift(tmp_path):
    sa = StopAuthority("a", "Owner", allow=["read"], state_dir=tmp_path)
    marker = tmp_path / "a.stop.hold"
    marker.write_text("{}", encoding="utf-8")
    marker.chmod(0o444)

    assert sa.is_killed()
    assert sa.lift("Owner", "clear readonly marker") is True
    assert not sa.is_killed()
    assert not marker.exists()


# =====================================================================
# 5. Lock contention vs permanent error (locks.py and guard.py)
# =====================================================================

def test_lock_contention_vs_permanent_error(tmp_path, monkeypatch):
    assert is_lock_contention(OSError(errno.EAGAIN, "busy"))
    assert is_lock_contention(OSError(errno.EACCES, "busy"))
    assert is_lock_contention(OSError(0, "Error"))
    assert not is_lock_contention(OSError(errno.ENOSPC, "disk full"))
    assert not is_lock_contention(OSError(errno.EBADF, "bad fd"))
    assert not is_lock_contention(OSError(errno.EIO, "io error"))

    # lock_file must fail fast on permanent error instead of waiting 30s.
    p = tmp_path / "test.lock"
    p.write_bytes(b"\0")
    with open(p, "r+b") as fh:
        if os.name == "nt":
            import msvcrt
            monkeypatch.setattr(msvcrt, "locking", lambda *a: (_ for _ in ()).throw(OSError(errno.ENOSPC, "disk full")))
        else:
            import fcntl
            monkeypatch.setattr(fcntl, "flock", lambda *a: (_ for _ in ()).throw(OSError(errno.ENOSPC, "disk full")))
        t0 = time.monotonic()
        with pytest.raises(OSError) as exc_info:
            lock_file(fh, "test", timeout=5.0)
        assert exc_info.value.errno == errno.ENOSPC
        assert time.monotonic() - t0 < 0.5


def test_try_switch_lock_fails_fast_on_permanent_error(tmp_path, monkeypatch):
    sa = StopAuthority("a", "Owner", allow=["read"], state_dir=tmp_path)
    if os.name == "nt":
        import msvcrt
        monkeypatch.setattr(msvcrt, "locking", lambda *a: (_ for _ in ()).throw(OSError(errno.EIO, "io error")))
    else:
        import fcntl
        monkeypatch.setattr(fcntl, "flock", lambda *a: (_ for _ in ()).throw(OSError(errno.EIO, "io error")))
    t0 = time.monotonic()
    assert sa._try_switch_lock(0.5) is None
    assert time.monotonic() - t0 < 0.2



def test_unknown_lock_error_errno_zero_retries_during_kill(tmp_path, monkeypatch):
    """An unknown OSError (such as errno 0 from Windows/Wine CRT locking) must
    be retried as contention rather than aborting kill() and dropping the stop
    from the log."""
    sa = StopAuthority("a", "Owner", allow=["read"], state_dir=tmp_path)
    calls = {"n": 0}
    if os.name == "nt":
        import msvcrt
        orig = msvcrt.locking

        def flaky_lock(fd, mode, nbytes):
            if mode == msvcrt.LK_NBLCK:
                calls["n"] += 1
                if calls["n"] <= 3:
                    raise OSError(0, "Error")
            return orig(fd, mode, nbytes)

        monkeypatch.setattr(msvcrt, "locking", flaky_lock)
    else:
        import fcntl
        orig = fcntl.flock

        def flaky_lock(fd, op):
            if op == (fcntl.LOCK_EX | fcntl.LOCK_NB):
                calls["n"] += 1
                if calls["n"] <= 3:
                    raise OSError(0, "Error")
            return orig(fd, op)

        monkeypatch.setattr(fcntl, "flock", flaky_lock)

    sa.kill("ops", "transient errno 0")
    assert calls["n"] >= 4
    assert sa.is_killed()
    assert any(e.get("event") == "stop" for e in sa.log.entries())
    assert verify(sa.log.path)[0]


@pytest.mark.skipif(os.name != "nt", reason="Windows empty read-only lock file test runs on Windows")
def test_windows_readonly_empty_log_lock_does_not_fail_kill(tmp_path):
    sa = StopAuthority("a", "Owner", allow=["read"], state_dir=tmp_path)
    sa.log.lock_path.write_bytes(b"")
    sa.log.lock_path.chmod(0o444)
    try:
        sa.kill("ops", "ro empty log lock")
        assert sa.is_killed()
    finally:
        with pytest.MonkeyPatch.context():
            try:
                os.chmod(sa.log.lock_path, stat.S_IWRITE | stat.S_IREAD)
            except OSError:
                pass


# =====================================================================
# 6. Windows-invalid agent_id characters and reserved device names
# =====================================================================

@pytest.mark.parametrize("bad_id", [
    "a*b", "a?b", "a|b", 'a"b', "a<b", "a>b", "a:b",
    "a\x01b", "a\tb", "a\nb",
    "bot.", "bot ",
    "CON", "con", "PRN", "AUX", "NUL", "nul.txt",
    "COM1", "com9", "LPT1", "lpt9.foo", "CON .bar",
])
def test_windows_invalid_agent_ids_rejected(bad_id, tmp_path):
    with pytest.raises(ValueError):
        _check_agent_id(bad_id, windows=True)
    if os.name == "nt":
        with pytest.raises(ValueError):
            StopAuthority(bad_id, "Owner", allow=["read"], state_dir=tmp_path)


@pytest.mark.skipif(os.name == "nt", reason="Linux keeps existing valid Linux agent_ids working")
def test_linux_existing_agent_ids_still_allowed(tmp_path):
    for aid in ["bot:1", "CON", "NUL", "bot.", "a*b"]:
        sa = StopAuthority(aid, "Owner", allow=["read"], state_dir=tmp_path)
        sa.kill("ops")
        assert sa.is_killed()
        assert sa.lift("Owner") is True


# =====================================================================
# 7. Explicit UTF-8 user files and closing output files in cli.py
# =====================================================================

def test_utf8_user_input_files_and_cli_closes_output_files(tmp_path):
    ev = tmp_path / "events.jsonl"
    ev.write_text(
        json.dumps({
            "ts": "2026-12-29T12:00:00Z",
            "channel": "email",
            "action": "send",
            "target": "caf\u00e9@example.com",
            "summary": "\u65e5\u672c\u8a9e",
        }, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    rows = list(EventLogAdapter(ev)._rows())
    assert rows[0]["target"] == "caf\u00e9@example.com"
    assert rows[0]["summary"] == "\u65e5\u672c\u8a9e"

    cfg = tmp_path / "mcp.json"
    cfg.write_text(
        json.dumps({"mcpServers": {"caf\u00e9": {"command": "echo"}}}, ensure_ascii=False),
        encoding="utf-8",
    )
    risk = load_and_scan(cfg)
    assert risk.score >= 0

    # cli.py scan --out and leak-check --out must close files cleanly (no ResourceWarning; removable on Windows).
    out_scan = tmp_path / "scan.md"
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", ResourceWarning)
        rc = cli_main(["scan", str(cfg), "--out", str(out_scan)])
    assert rc == 0
    assert not [w for w in caught if issubclass(w.category, ResourceWarning)]
    assert out_scan.exists()
    out_scan.unlink()

    log_path = tmp_path / "ev.jsonl"
    assert cli_main([
        "record-stop", "--log", str(log_path), "--agent", "bot", "--by", "Owner",
        "--at", "2026-12-29T11:00:00Z",
    ]) == 0
    out_leak = tmp_path / "leak.md"
    with warnings.catch_warnings(record=True) as caught2:
        warnings.simplefilter("always", ResourceWarning)
        rc2 = cli_main([
            "leak-check", "--agent", "bot", "--log", str(log_path), "--events", str(ev),
            "--out", str(out_leak),
        ])
    assert rc2 == 2
    assert not [w for w in caught2 if issubclass(w.category, ResourceWarning)]
    assert out_leak.exists()
    out_leak.unlink()

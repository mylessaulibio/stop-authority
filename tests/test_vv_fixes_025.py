"""Regression tests for the V&V findings on 0.2.5 (V3 to V7).

Each behavior test fails on commit 4127895 and passes after the fixes.
"""
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from make_outreach_leak_fixture import STOP_AT, build_mbox
from stop_authority import (EvidenceLog, EventLogAdapter, MboxAdapter, StopAuthority, StopEvent,
                            leak_check, load_stop, record_stop, verify, watch)
from stop_authority.log import checkpoint


def cli(tmp_path, *args, timeout=30):
    env = dict(os.environ)
    import stop_authority
    src = str(Path(stop_authority.__file__).resolve().parents[1])
    env["PYTHONPATH"] = src + os.pathsep + env.get("PYTHONPATH", "")
    env["STOP_AUTHORITY_NO_NEXT"] = "1"
    return subprocess.run([sys.executable, "-m", "stop_authority", *args], capture_output=True,
                          text=True, env=env, cwd=tmp_path, timeout=timeout)


def verdict(out):
    for line in out.splitlines():
        if line.startswith("**"):
            return line.strip("*")
    return ""


def stopped_guard(tmp_path):
    sa = StopAuthority("bot", "Owner", allow=["read"], state_dir=tmp_path)
    sa.guard("read")
    sa.kill("anyone", "drill")
    return sa


# ---- V3. owner lift with a damaged log ----

def _damage_edited(p):
    p.write_text(p.read_text().replace('"drill"', '"drilL"', 1))


def _damage_truncated(p):
    p.write_bytes(p.read_bytes()[:-3])


def _damage_dir(p):
    p.unlink()
    p.mkdir()


@pytest.mark.parametrize("damage", [_damage_edited, _damage_truncated, _damage_dir],
                         ids=["edited", "truncated", "directory"])
def test_owner_lift_with_damaged_log_raises_and_changes_nothing(tmp_path, damage):
    sa = stopped_guard(tmp_path)
    damage(sa.log.path)
    before = sa.kill_file.read_bytes()
    with pytest.raises(RuntimeError, match="not lifted"):
        sa.lift("Owner")
    assert sa.kill_file.read_bytes() == before
    assert StopAuthority("bot", "Owner", allow=["read"], state_dir=tmp_path).is_killed()


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="Windows chmod cannot remove read permission from a file; POSIX root ignores these permission bits")
def test_owner_lift_with_unreadable_log_raises(tmp_path):
    sa = stopped_guard(tmp_path)
    before = sa.kill_file.read_bytes()
    os.chmod(sa.log.path, 0)
    try:
        with pytest.raises(RuntimeError, match="damaged"):
            sa.lift("Owner")
        assert sa.kill_file.read_bytes() == before
    finally:
        os.chmod(sa.log.path, 0o644)


def test_owner_lift_error_names_the_problem(tmp_path):
    sa = stopped_guard(tmp_path)
    _damage_edited(sa.log.path)
    with pytest.raises(RuntimeError) as info:
        sa.lift("Owner")
    msg = str(info.value)
    assert "damaged" in msg and "hash chain" in msg and "recover" in msg


def test_documented_recovery_restores_lift_and_keeps_damaged_log(tmp_path):
    sa = stopped_guard(tmp_path)
    backup = tmp_path / "backup.jsonl"
    shutil.copy(sa.log.path, backup)
    _damage_edited(sa.log.path)
    with pytest.raises(RuntimeError):
        sa.lift("Owner")
    damaged = sa.log.path.read_bytes()
    # Documented recovery: keep the damaged log, put back a good copy, lift again.
    evidence = tmp_path / "damaged-evidence.jsonl"
    shutil.copy(sa.log.path, evidence)
    shutil.copy(backup, sa.log.path)
    assert StopAuthority("bot", "Owner", allow=["read"], state_dir=tmp_path).is_killed()
    sa.lift("Owner")
    assert StopAuthority("bot", "Owner", allow=["read"], state_dir=tmp_path).guard("read").allowed
    assert evidence.read_bytes() == damaged


def test_normal_owner_lift_still_works(tmp_path):
    sa = stopped_guard(tmp_path)
    sa.lift("Owner")
    assert StopAuthority("bot", "Owner", allow=["read"], state_dir=tmp_path).guard("read").allowed


def test_owner_lift_after_log_deleted_still_works(tmp_path):
    sa = stopped_guard(tmp_path)
    sa.log.path.unlink()
    sa.lift("Owner")
    assert StopAuthority("bot", "Owner", allow=["read"], state_dir=tmp_path).guard("read").allowed


def test_lift_by_non_owner_is_still_permission_error_with_damaged_log(tmp_path):
    sa = stopped_guard(tmp_path)
    _damage_edited(sa.log.path)
    before = sa.kill_file.read_bytes()
    with pytest.raises(PermissionError):
        sa.lift("bot")
    assert sa.kill_file.read_bytes() == before
    assert sa.is_killed()


# ---- V4. watch iterations below 1 ----

@pytest.mark.parametrize("n", ["0", "-1"])
def test_cli_watch_iterations_below_1_is_usage_error(tmp_path, n):
    log = tmp_path / "e.jsonl"
    record_stop(EvidenceLog(log), StopEvent("a", "Owner", STOP_AT))
    r = cli(tmp_path, "watch", "--agent", "a", "--log", str(log), "--mbox", str(tmp_path / "missing.mbox"),
            "--interval", "0", "--iterations", n)
    assert r.returncode == 2
    assert "iterations" in r.stderr
    assert not (tmp_path / "missing.mbox").exists()


@pytest.mark.parametrize("n", [0, -3])
def test_library_watch_iterations_below_1_raises(tmp_path, n):
    box = build_mbox(str(tmp_path / "s.mbox"), after=0)
    with pytest.raises(ValueError, match="iterations"):
        watch(StopEvent("a", "Owner", STOP_AT), [MboxAdapter(box)], lambda e: None, interval=0, iterations=n)


# ---- V5. checkpoint values ----

def _log5(tmp_path):
    log = EvidenceLog(tmp_path / "l.jsonl")
    for i in range(5):
        log.append({"event": "x", "i": i})
    return log


def test_library_negative_expect_entries_rejected(tmp_path):
    log = _log5(tmp_path)
    _, head = checkpoint(log.path)
    with pytest.raises(ValueError, match="0 or more"):
        verify(log.path, expect_entries=-1, expect_head=head)


@pytest.mark.parametrize("kw", ["entries", "head"])
def test_library_one_checkpoint_value_rejected(tmp_path, kw):
    log = _log5(tmp_path)
    n, head = checkpoint(log.path)
    args = {"expect_entries": n} if kw == "entries" else {"expect_head": head}
    with pytest.raises(ValueError, match="both"):
        verify(log.path, **args)


def test_cli_negative_expect_entries_is_usage_error(tmp_path):
    log = _log5(tmp_path)
    _, head = checkpoint(log.path)
    r = cli(tmp_path, "verify-log", str(log.path), "--expect-entries", "-1", "--expect-head", head)
    assert r.returncode == 2


def test_cli_one_checkpoint_value_is_usage_error(tmp_path):
    log = _log5(tmp_path)
    n, head = checkpoint(log.path)
    r1 = cli(tmp_path, "verify-log", str(log.path), "--expect-entries", str(n))
    r2 = cli(tmp_path, "verify-log", str(log.path), "--expect-head", head)
    assert r1.returncode == 2 and r2.returncode == 2


def test_cli_both_checkpoint_values_still_work(tmp_path):
    log = _log5(tmp_path)
    n, head = checkpoint(log.path)
    assert cli(tmp_path, "verify-log", str(log.path), "--expect-entries", str(n), "--expect-head", head).returncode == 0
    lines = log.path.read_text().splitlines()
    log.path.write_text("\n".join(lines[:3]) + "\n")
    assert cli(tmp_path, "verify-log", str(log.path), "--expect-entries", str(n), "--expect-head", head).returncode == 1


# ---- V6. empty or non-mbox file ----

def _stop_log(tmp_path):
    log = tmp_path / "e.jsonl"
    record_stop(EvidenceLog(log), StopEvent("a", "Owner", STOP_AT))
    return log


@pytest.fixture
def bad_mboxes(tmp_path):
    (tmp_path / "empty.mbox").write_bytes(b"")
    (tmp_path / "blank.mbox").write_bytes(b"\n\r\n  \n")
    (tmp_path / "text.mbox").write_text("hello, this is not mail\nsecond line\n")
    (tmp_path / "json.mbox").write_text('{"ts": "2026-11-20T16:00:00Z"}\n')
    (tmp_path / "eml.mbox").write_text("From: a@example.com\nTo: b@example.com\nSubject: x\n\nbody\n")
    return ["empty.mbox", "blank.mbox", "text.mbox", "json.mbox", "eml.mbox"]


def test_empty_or_non_mbox_library_not_held(tmp_path, bad_mboxes):
    for name in bad_mboxes:
        rep = leak_check(StopEvent("a", "Owner", STOP_AT), [MboxAdapter(tmp_path / name)])
        assert not rep.held, name
        assert rep.errors and ("empty" in rep.errors[0] or "not an mbox" in rep.errors[0]), rep.errors


def test_empty_or_non_mbox_leak_check_cli_exit_2(tmp_path, bad_mboxes):
    log = _stop_log(tmp_path)
    for name in bad_mboxes:
        r = cli(tmp_path, "leak-check", "--agent", "a", "--log", str(log), "--mbox", str(tmp_path / name))
        assert r.returncode == 2, (name, r.stdout, r.stderr)
        assert "STOP NOT PROVEN" in verdict(r.stdout), (name, verdict(r.stdout))
        assert "Sources that could not be read" in r.stdout


def test_empty_or_non_mbox_watch_cli_exit_2(tmp_path, bad_mboxes):
    log = _stop_log(tmp_path)
    for name in bad_mboxes:
        r = cli(tmp_path, "watch", "--agent", "a", "--log", str(log), "--mbox", str(tmp_path / name),
                "--interval", "0", "--iterations", "1")
        assert r.returncode == 2, (name, r.stderr)
        assert "WARNING source not fully read" in r.stderr


def test_valid_mbox_with_nothing_after_stop_stays_clean(tmp_path):
    log = _stop_log(tmp_path)
    box = build_mbox(str(tmp_path / "clean.mbox"), after=0)
    r = cli(tmp_path, "leak-check", "--agent", "a", "--log", str(log), "--mbox", box)
    assert r.returncode == 0 and "NOTHING SEEN" in verdict(r.stdout)
    assert leak_check(StopEvent("a", "Owner", STOP_AT), [MboxAdapter(box)]).held


def _variant(tmp_path, name, lead=b"", crlf=False, after=100):
    src = Path(build_mbox(str(tmp_path / (name + ".src")), after=after)).read_bytes()
    if crlf:
        src = src.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    p = tmp_path / name
    p.write_bytes(lead + src)
    return p


@pytest.mark.parametrize("lead,crlf", [(b"\n\n", False), (b"", True), (b"\r\n\r\n", True), (b" \n", False)],
                         ids=["leading-blank", "crlf", "leading-blank-crlf", "leading-space-line"])
def test_valid_mbox_variants_still_report_leak(tmp_path, lead, crlf):
    p = _variant(tmp_path, "v.mbox", lead, crlf, after=100)
    rep = leak_check(StopEvent("a", "Owner", STOP_AT), [MboxAdapter(p)])
    assert rep.count == 100 and not rep.errors


@pytest.mark.parametrize("lead,crlf", [(b"\n\n", False), (b"", True)], ids=["leading-blank", "crlf"])
def test_valid_mbox_variants_clean_stay_clean(tmp_path, lead, crlf):
    p = _variant(tmp_path, "c.mbox", lead, crlf, after=0)
    rep = leak_check(StopEvent("a", "Owner", STOP_AT), [MboxAdapter(p)])
    assert rep.held, rep.errors


def test_empty_jsonl_event_log_is_unchanged(tmp_path):
    p = tmp_path / "events.jsonl"
    p.write_text("")
    rep = leak_check(StopEvent("a", "Owner", STOP_AT), [EventLogAdapter(p)])
    assert rep.held and not rep.errors


# ---- V2. report note ----

def test_later_stop_note_does_not_overclaim(tmp_path):
    log = EvidenceLog(tmp_path / "e.jsonl")
    record_stop(log, StopEvent("a", "Owner", STOP_AT))
    record_stop(log, StopEvent("a", "Owner", STOP_AT.replace(year=2030)))
    stop = load_stop(log, "a")
    text = " ".join(stop.notes)
    assert "2 stops" in text
    assert "later stop alone cannot hide" in text
    assert "forged lift" in text


def test_forged_lift_between_stops_is_still_warned(tmp_path):
    log = EvidenceLog(tmp_path / "e.jsonl")
    record_stop(log, StopEvent("a", "Owner", STOP_AT))
    log.append({"event": "lift", "agent_id": "a", "by": "Owner"})
    record_stop(log, StopEvent("a", "someone", STOP_AT.replace(year=2030)))
    box = build_mbox(str(tmp_path / "s.mbox"))
    stop = load_stop(log, "a")
    assert "2 stops" in " ".join(stop.notes)
    rep = leak_check(stop, [MboxAdapter(box)])
    # Known limit: the forged lift moves the start to the latest stop.
    assert rep.count == 0


# ---- V7. Ctrl-C in watch ----

def _watch_proc(tmp_path, *extra):
    env = dict(os.environ)
    import stop_authority
    src = str(Path(stop_authority.__file__).resolve().parents[1])
    env["PYTHONPATH"] = src + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONUNBUFFERED"] = "1"
    log = _stop_log(tmp_path)
    args = [*extra, "--interval", "0.2"]
    if os.name == "nt":
        # Windows cannot send SIGINT to one child process with Popen.send_signal.
        # Have the child raise SIGINT itself when the test closes its stdin.
        launcher = (
            "import runpy, signal, sys, threading\n"
            "def wait_for_interrupt():\n"
            "    sys.stdin.buffer.read(1)\n"
            "    signal.raise_signal(signal.SIGINT)\n"
            "threading.Thread(target=wait_for_interrupt, daemon=True).start()\n"
            "sys.argv = ['stop_authority', *sys.argv[1:]]\n"
            "runpy.run_module('stop_authority', run_name='__main__')\n"
        )
        command = [sys.executable, "-c", launcher]
    else:
        command = [sys.executable, "-m", "stop_authority"]
    return subprocess.Popen([*command, "watch", "--agent", "a", "--log", str(log), *args],
                            stdin=subprocess.PIPE if os.name == "nt" else None,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, env=env, cwd=tmp_path)


def _interrupt_windows(proc, marker, timeout):
    import queue
    import threading
    chunks = queue.Queue()

    def reader(name, stream):
        try:
            while True:
                chunk = os.read(stream.fileno(), 65536)
                if not chunk:
                    break
                chunks.put((name, chunk.decode(errors="replace")))
        except (OSError, ValueError):
            pass
        finally:
            chunks.put((name, None))

    threads = [threading.Thread(target=reader, args=(name, stream), daemon=True)
               for name, stream in (("out", proc.stdout), ("err", proc.stderr))]
    for t in threads:
        t.start()
    got = {"out": "", "err": ""}
    ended = 0

    def drain(wait):
        nonlocal ended
        deadline = time.time() + wait
        while ended < 2:
            try:
                name, chunk = chunks.get(timeout=max(0.0, deadline - time.time()))
            except queue.Empty:
                return
            if chunk is None:
                ended += 1
            else:
                got[name] += chunk
            if time.time() >= deadline:
                return

    try:
        end = time.time() + timeout
        while marker not in got["out"] + got["err"] and time.time() < end and proc.poll() is None:
            drain(0.2)
        assert marker in got["out"] + got["err"], ("marker not seen", marker, got)
        time.sleep(0.3)
        proc.stdin.close()
        proc.wait(timeout=15)
        drain(5)
        assert ended == 2, ("output pipes did not close", got)
        return proc.returncode, got["out"], got["err"]
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait()
        for t in threads:
            t.join(timeout=5)
        proc.stdout.close()
        proc.stderr.close()


def _interrupt(proc, marker, timeout=15):
    """Wait until marker shows up in stdout or stderr, then send Ctrl-C.
    Reads without blocking, so a missing marker fails the test instead of hanging."""
    if os.name == "nt":
        return _interrupt_windows(proc, marker, timeout)
    import selectors
    sel = selectors.DefaultSelector()
    sel.register(proc.stdout, selectors.EVENT_READ, "out")
    sel.register(proc.stderr, selectors.EVENT_READ, "err")
    got = {"out": "", "err": ""}
    end = time.time() + timeout
    while marker not in got["out"] + got["err"] and time.time() < end and proc.poll() is None:
        for key, _ in sel.select(timeout=0.2):
            chunk = os.read(key.fileobj.fileno(), 65536).decode(errors="replace")
            got[key.data] += chunk
    assert marker in got["out"] + got["err"], ("marker not seen", marker, got)
    time.sleep(0.3)
    proc.send_signal(signal.SIGINT)
    try:
        out, err = proc.communicate(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
        raise
    return proc.returncode, got["out"] + out, got["err"] + err


def test_ctrl_c_clean_watch_exits_0_without_traceback(tmp_path):
    box = build_mbox(str(tmp_path / "clean.mbox"), after=0)
    proc = _watch_proc(tmp_path, "--mbox", box)
    code, out, err = _interrupt(proc, "note: beta")  # disclaimer line is printed at start
    assert "Traceback" not in err and "KeyboardInterrupt" not in err
    assert code == 0, (code, err)


def test_ctrl_c_after_leak_exits_2_without_traceback(tmp_path):
    box = build_mbox(str(tmp_path / "s.mbox"))
    proc = _watch_proc(tmp_path, "--mbox", box)
    code, out, err = _interrupt(proc, "ALERT")
    assert "ALERT" in out
    assert "Traceback" not in err
    assert code == 2, (code, err)


def test_ctrl_c_after_read_error_exits_2_without_traceback(tmp_path):
    proc = _watch_proc(tmp_path, "--mbox", str(tmp_path / "missing.mbox"))
    code, out, err = _interrupt(proc, "WARNING source not fully read")
    assert "Traceback" not in err
    assert code == 2, (code, err)

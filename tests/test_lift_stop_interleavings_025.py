"""Deterministic regression tests for F1 (lost stop during lift) and F2 (log order).

Pauses lift() at every step boundary (before and after each file read, write,
unlink, os.replace, and log append) and completes a stop from a signal handler,
another thread, and another process. Also covers crashes at each step,
concurrent lifts, concurrent kills, marker cleanup, unlistable state_dir,
legacy .stop.hold markers, 0.2.4 state compatibility, and leak_check with
superseded lifts.

Fails on 0c3f4f3 (RC2) and passes on RC3.
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

from stop_authority import StopAuthority
from stop_authority.leak import StopEvent, leak_check, load_stop, record_stop
from stop_authority.log import EvidenceLog, verify

SRC = str(Path(__file__).resolve().parents[1] / "src")


def _fresh(d: Path) -> StopAuthority:
    return StopAuthority("bot", "Owner", allow=["read"], state_dir=d)


def _complete_stop(d: Path, sa: StopAuthority, mode: str, tag: str) -> None:
    """Complete a stop via signal handler, another thread, or another process."""
    if mode == "signal":
        err = []

        def handler(signum, frame):
            try:
                sa.kill("sig", f"stop-{tag}")
            except Exception as exc:
                err.append(exc)

        sig = signal.SIGINT if os.name == "nt" else signal.SIGUSR1
        old = signal.signal(sig, handler)
        try:
            if os.name == "nt":
                signal.raise_signal(sig)
            else:
                os.kill(os.getpid(), sig)
        finally:
            signal.signal(sig, old)
        assert not err, f"signal kill raised: {err}"
    elif mode == "thread":
        done = threading.Event()
        err = []

        def runner():
            try:
                _fresh(d).kill("thr", f"stop-{tag}")
            except Exception as exc:
                err.append(exc)
            finally:
                done.set()

        t = threading.Thread(target=runner)
        t.start()
        assert done.wait(5.0), "thread kill did not finish in time"
        t.join(1.0)
        assert not err, f"thread kill raised: {err}"
    elif mode == "process":
        code = (
            f"import os, sys\n"
            f"if os.path.isdir({SRC!r}): sys.path.insert(0, {SRC!r})\n"
            f"from stop_authority import StopAuthority\n"
            f"StopAuthority('bot', 'Owner', allow=['read'], state_dir={str(d)!r})"
            f".kill('proc', {('stop-' + tag)!r})\n"
        )
        p = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=10)
        assert p.returncode == 0, f"process kill failed: {p.stderr}"
    else:
        raise ValueError(mode)


def _assert_stopped_and_recoverable(d: Path, lift_ret) -> None:
    sa = _fresh(d)
    assert not sa.guard("read").allowed, "agent was ALLOWED after a completed stop during lift"
    kf = json.loads(sa.kill_file.read_text())
    assert kf.get("killed") is True, f"kill.json disagrees with stop: {kf}"
    ok, bad, msg = verify(sa.log.path)
    assert ok, f"log chain broken at {bad}: {msg}"
    sl = [e.get("event") for e in sa.log.entries() if e.get("event") in ("stop", "lift")]
    assert sl and sl[-1] == "stop", f"log shows completed stop as lifted: {sl}"
    if lift_ret is not None:
        assert lift_ret is False, f"overtaken lift should return False, got {lift_ret!r}"

    # Owner must be able to lift cleanly afterwards.
    res = sa.lift("Owner", "owner-recovery")
    if res is not None:
        assert res is True
    assert sa.guard("read").allowed, "owner could not lift after overtaken lift"
    kf2 = json.loads(sa.kill_file.read_text())
    assert kf2.get("killed") is False
    # No leftover markers for bot.
    leftover = [p.name for p in d.iterdir() if p.name == "bot.stop.hold" or p.name.startswith("bot.stop.hold.")]
    assert not leftover, f"leftover markers after owner lift: {leftover}"


BOUNDARIES = [
    "before_log_problem",
    "after_log_problem",
    "before_marker_read",
    "after_marker_read",
    "before_log_append",
    "after_log_append",
    "before_unlink",
    "after_unlink",
    "before_write_kill_file",
    "before_os_replace",
    "after_write_kill_file",
]


@pytest.mark.parametrize("mode", ["signal", "thread", "process"])
@pytest.mark.parametrize("boundary", BOUNDARIES)
def test_stop_at_every_lift_boundary_survives(tmp_path, monkeypatch, mode, boundary):
    sa = _fresh(tmp_path)
    sa.kill("init", "initial")

    fired = [False]
    in_lift_write = [False]

    def trigger():
        if not fired[0]:
            fired[0] = True
            _complete_stop(tmp_path, sa, mode, f"{mode}-{boundary}")

    if boundary in ("before_log_problem", "after_log_problem"):
        orig = sa._log_problem

        def hooked():
            if boundary == "before_log_problem":
                trigger()
            res = orig()
            if boundary == "after_log_problem":
                trigger()
            return res

        monkeypatch.setattr(sa, "_log_problem", hooked)

    elif boundary in ("before_marker_read", "after_marker_read"):
        if hasattr(sa, "_list_hold_markers"):
            orig = sa._list_hold_markers
            calls = [0]

            def hooked():
                calls[0] += 1
                # Call 2 is the post-unlink marker read before _write_kill_file
                # (outside log._lock so thread/process stops can complete cleanly;
                # in RC4 _append_lift_entry moved after _write_kill_file).
                if calls[0] == 2 and boundary == "before_marker_read":
                    trigger()
                res = orig()
                if calls[0] == 2 and boundary == "after_marker_read":
                    trigger()
                return res

            monkeypatch.setattr(sa, "_list_hold_markers", hooked)
        else:
            orig = sa._read_hold
            calls = [0]

            def hooked():
                calls[0] += 1
                if calls[0] == 2 and boundary == "before_marker_read":
                    trigger()
                res = orig()
                if calls[0] == 2 and boundary == "after_marker_read":
                    trigger()
                return res

            monkeypatch.setattr(sa, "_read_hold", hooked)

    elif boundary in ("before_log_append", "after_log_append"):
        if hasattr(sa, "_append_lift_entry"):
            orig = sa._append_lift_entry

            def hooked(*args, **kwargs):
                if boundary == "before_log_append":
                    trigger()
                res = orig(*args, **kwargs)
                if boundary == "after_log_append":
                    trigger()
                return res

            monkeypatch.setattr(sa, "_append_lift_entry", hooked)
        else:
            orig = sa.log.append

            def hooked(ev):
                is_lift = ev.get("event") in ("lift", "lift_superseded")
                if is_lift and boundary == "before_log_append":
                    trigger()
                res = orig(ev)
                if is_lift and boundary == "after_log_append":
                    trigger()
                return res

            monkeypatch.setattr(sa.log, "append", hooked)

    elif boundary in ("before_unlink", "after_unlink"):
        orig_unlink = Path.unlink

        def hooked_unlink(self, *args, **kwargs):
            is_hold = self.name == "bot.stop.hold" or self.name.startswith("bot.stop.hold.")
            if is_hold and boundary == "before_unlink":
                trigger()
            res = orig_unlink(self, *args, **kwargs)
            if is_hold and boundary == "after_unlink":
                trigger()
            return res

        monkeypatch.setattr(Path, "unlink", hooked_unlink)

    elif boundary in ("before_write_kill_file", "after_write_kill_file"):
        orig = sa._write_kill_file

        def hooked(state):
            is_lift_write = state.get("killed") is False
            if is_lift_write and boundary == "before_write_kill_file":
                trigger()
            res = orig(state)
            if is_lift_write and boundary == "after_write_kill_file":
                trigger()
            return res

        monkeypatch.setattr(sa, "_write_kill_file", hooked)

    elif boundary == "before_os_replace":
        orig_wkf = sa._write_kill_file
        orig_replace = os.replace

        def hooked_wkf(state):
            if state.get("killed") is False:
                in_lift_write[0] = True
                try:
                    return orig_wkf(state)
                finally:
                    in_lift_write[0] = False
            return orig_wkf(state)

        def hooked_replace(src, dst):
            if in_lift_write[0] and Path(dst).name == "bot.kill.json":
                trigger()
            return orig_replace(src, dst)

        monkeypatch.setattr(sa, "_write_kill_file", hooked_wkf)
        monkeypatch.setattr(os, "replace", hooked_replace)

    ret = sa.lift("Owner", f"lift-{boundary}")
    assert fired[0], f"hook did not fire for {mode}/{boundary}"
    _assert_stopped_and_recoverable(tmp_path, ret)


@pytest.mark.parametrize("step", ["log_problem", "log_append", "unlink", "write_kill_file"])
def test_crash_at_every_lift_step_fails_closed_and_recovers(tmp_path, monkeypatch, step):
    sa = _fresh(tmp_path)
    sa.kill("init", "initial")

    if step == "log_problem":
        monkeypatch.setattr(sa, "_log_problem", lambda: (_ for _ in ()).throw(SystemExit("boom")))
    elif step == "log_append":
        orig = sa.log.append

        def crash_append(ev):
            if ev.get("event") in ("lift", "lift_superseded"):
                raise SystemExit("boom")
            return orig(ev)

        monkeypatch.setattr(sa.log, "append", crash_append)
    elif step == "unlink":
        orig_unlink = Path.unlink

        def crash_unlink(self, *args, **kwargs):
            if self.name == "bot.stop.hold" or self.name.startswith("bot.stop.hold."):
                raise SystemExit("boom")
            return orig_unlink(self, *args, **kwargs)

        monkeypatch.setattr(Path, "unlink", crash_unlink)
    elif step == "write_kill_file":
        monkeypatch.setattr(sa, "_write_kill_file", lambda state: (_ for _ in ()).throw(SystemExit("boom")))

    with pytest.raises(SystemExit):
        sa.lift("Owner", "crashing")

    monkeypatch.undo()
    sa2 = _fresh(tmp_path)
    assert not sa2.guard("read").allowed, f"agent became allowed after lift crash at {step}"
    sa2.lift("Owner", "recover")
    assert sa2.guard("read").allowed


def test_two_concurrent_lifts_and_several_concurrent_kills(tmp_path):
    sa = _fresh(tmp_path)
    sa.kill("init", "initial")

    # Two concurrent lifts
    barrier = threading.Barrier(2)
    errs = []

    def do_lift():
        try:
            barrier.wait(5.0)
            _fresh(tmp_path).lift("Owner", "concurrent-lift")
        except Exception as exc:
            errs.append(exc)

    ts = [threading.Thread(target=do_lift) for _ in range(2)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(5.0)
    assert not errs
    assert _fresh(tmp_path).guard("read").allowed
    assert verify(sa.log.path)[0]

    # Six concurrent kills
    kbarrier = threading.Barrier(6)
    kerrs = []

    def do_kill(i):
        try:
            kbarrier.wait(5.0)
            _fresh(tmp_path).kill(f"op-{i}", f"concurrent-{i}")
        except Exception as exc:
            kerrs.append(exc)

    kts = [threading.Thread(target=do_kill, args=(i,)) for i in range(6)]
    for t in kts:
        t.start()
    for t in kts:
        t.join(5.0)
    assert not kerrs
    assert not _fresh(tmp_path).guard("read").allowed
    assert verify(sa.log.path)[0]

    # Sequential kills must not pile up marker files.
    for i in range(20):
        sa.kill("ops", f"seq-{i}")
    markers = [p.name for p in tmp_path.iterdir() if p.name == "bot.stop.hold" or p.name.startswith("bot.stop.hold.")]
    assert len(markers) == 1, f"markers piled up: {markers}"

    # Single owner lift clears everything.
    sa.lift("Owner", "clear-all")
    assert _fresh(tmp_path).guard("read").allowed
    markers_after = [p.name for p in tmp_path.iterdir() if p.name == "bot.stop.hold" or p.name.startswith("bot.stop.hold.")]
    assert not markers_after


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="Windows chmod cannot make a folder traversable but not listable")
def test_unlistable_state_dir_fails_closed(tmp_path):
    sa = _fresh(tmp_path)
    sa.kill("init", "stop")
    sa.lift("Owner", "clear")
    assert sa.guard("read").allowed

    # Execute-only (0o111): files can be opened by exact path, but directory cannot be listed.
    tmp_path.chmod(0o111)
    try:
        assert not sa.guard("read").allowed, "unlistable state_dir must fail closed"
        with pytest.raises(PermissionError):
            sa.lift("Owner", "cannot-list")
    finally:
        tmp_path.chmod(0o755)


def test_legacy_stop_hold_and_024_state_compatibility(tmp_path):
    # 1. Legacy/manual <agent_id>.stop.hold blocks guard() and is cleared by lift().
    d1 = tmp_path / "legacy"
    sa1 = _fresh(d1)
    (d1 / "bot.stop.hold").write_text("manual")
    assert not sa1.guard("read").allowed
    sa1.lift("Owner", "clear-legacy")
    assert sa1.guard("read").allowed
    assert not (d1 / "bot.stop.hold").exists()

    # 2. 0.2.4 state: kill.json killed=True, no marker, stop in log -> stopped, then liftable.
    d2 = tmp_path / "v024"
    d2.mkdir()
    (d2 / "bot.kill.json").write_text(json.dumps({"killed": True, "by": "ops", "reason": "024", "ts": 1.0}))
    log = EvidenceLog(d2 / "bot.log.jsonl")
    record_stop(log, StopEvent("bot", "ops", datetime(2026, 12, 29, 10, 0, tzinfo=timezone.utc), ["all"], "024"))
    sa2 = _fresh(d2)
    assert not sa2.guard("read").allowed
    sa2.lift("Owner", "lift-024")
    assert sa2.guard("read").allowed


def test_superseded_lift_does_not_count_as_owner_lift_in_leak_check(tmp_path, monkeypatch):
    sa = _fresh(tmp_path)
    t1 = datetime(2026, 12, 29, 10, 0, tzinfo=timezone.utc)
    record_stop(sa.log, StopEvent("bot", "ops", t1, ["all"], "first"))
    # Trigger a superseded lift by injecting a kill during _log_problem.
    orig_lp = sa._log_problem
    fired = [False]

    def hooked():
        res = orig_lp()
        if not fired[0]:
            fired[0] = True
            _fresh(tmp_path).kill("ops2", "second-during-lift")
        return res

    monkeypatch.setattr(sa, "_log_problem", hooked)
    ret = sa.lift("Owner", "overtaken")
    monkeypatch.undo()
    assert ret is False
    # load_stop must still start at the earlier stop t1, because the overtaken lift
    # did NOT lift the stop.
    stop = load_stop(sa.log, "bot")
    assert stop.at == t1, f"overtaken lift hid earlier stop! got {stop.at}"


@pytest.mark.parametrize("step", ["after_hold_before_kf", "after_kf_before_log"])
def test_crash_at_every_kill_step_fails_closed_and_recovers(tmp_path, monkeypatch, step):
    sa = _fresh(tmp_path)
    if step == "after_hold_before_kf":
        monkeypatch.setattr(sa, "_write_kill_file", lambda s: (_ for _ in ()).throw(SystemExit("boom")))
    elif step == "after_kf_before_log":
        orig = sa.log.append

        def crash_stop(ev):
            if ev.get("event") == "stop":
                raise SystemExit("boom")
            return orig(ev)

        monkeypatch.setattr(sa.log, "append", crash_stop)

    with pytest.raises(SystemExit):
        sa.kill("ops", f"crash-{step}")

    monkeypatch.undo()
    sa2 = _fresh(tmp_path)
    assert not sa2.guard("read").allowed, f"agent allowed after kill crash at {step}"
    assert sa2.lift("Owner", "recover") is True
    assert sa2.guard("read").allowed


def test_two_concurrent_lifts_and_concurrent_kills_across_processes(tmp_path):
    sa = _fresh(tmp_path)
    sa.kill("init", "initial")

    lift_code = (
        f"import os, sys\n"
        f"if os.path.isdir({SRC!r}): sys.path.insert(0, {SRC!r})\n"
        f"from stop_authority import StopAuthority\n"
        f"StopAuthority('bot', 'Owner', allow=['read'], state_dir={str(tmp_path)!r}).lift('Owner', 'proc-lift')\n"
    )
    ps = [subprocess.Popen([sys.executable, "-c", lift_code]) for _ in range(2)]
    assert all(p.wait(30) == 0 for p in ps)
    assert _fresh(tmp_path).guard("read").allowed
    assert verify(sa.log.path)[0]

    kill_code = (
        f"import os, sys\n"
        f"if os.path.isdir({SRC!r}): sys.path.insert(0, {SRC!r})\n"
        f"from stop_authority import StopAuthority\n"
        f"StopAuthority('bot', 'Owner', allow=['read'], state_dir={str(tmp_path)!r}).kill('proc', 'proc-kill')\n"
    )
    kps = [subprocess.Popen([sys.executable, "-c", kill_code]) for _ in range(4)]
    assert all(p.wait(30) == 0 for p in kps)
    assert not _fresh(tmp_path).guard("read").allowed
    assert verify(sa.log.path)[0]
    assert _fresh(tmp_path).lift("Owner", "after-proc-kills") is True
    assert _fresh(tmp_path).guard("read").allowed

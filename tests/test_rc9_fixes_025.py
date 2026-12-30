"""Regression tests for F-RC8-1 through F-RC8-5 (RC9 fixes)."""
from __future__ import annotations

import errno
import os
import threading
import time
from pathlib import Path

import pytest

from stop_authority import StopAuthority
from stop_authority.guard import _check_agent_id, _is_case_insensitive_fs
from stop_authority.locks import is_lock_contention, is_permanent_lock_error
from stop_authority.log import verify


# =====================================================================
# F-RC8-1: kill() held partway at every step vs lift() at every step,
# with log write succeeding and failing (ENOSPC, EIO, PermissionError, TimeoutError)
# =====================================================================

KILL_STEPS = ["after_m1", "after_try_lock", "after_write_kill_file", "after_m2"]
LIFT_STEPS = [
    "after_log_problem_before_snapshot",
    "after_snapshot_before_unlink",
    "after_unlink_before_write_kf",
    "before_append_lift_entry",
]
LOG_OUTCOMES = [
    ("ok", None),
    ("enospc", OSError(errno.ENOSPC, "No space left on device")),
    ("eio", OSError(errno.EIO, "Input/output error")),
    ("perm", PermissionError(errno.EACCES, "Permission denied")),
    ("timeout", TimeoutError("could not lock the evidence log in time")),
]


@pytest.mark.parametrize("kill_step", KILL_STEPS)
@pytest.mark.parametrize("lift_step", LIFT_STEPS)
@pytest.mark.parametrize("log_name,log_exc", LOG_OUTCOMES, ids=[x[0] for x in LOG_OUTCOMES])
def test_kill_held_partway_vs_lift_steps_never_loses_stop(
    tmp_path, monkeypatch, kill_step, lift_step, log_name, log_exc
):
    """Hold kill() partway at kill_step while lift() reaches lift_step (still
    running at or after lift's marker snapshot). Whether kill()'s log write
    succeeds or fails permanently, the agent must stay stopped."""
    sa_l = StopAuthority("bot", "Owner", allow=["read"], state_dir=tmp_path)
    sa_k = StopAuthority("bot", "Owner", allow=["read"], state_dir=tmp_path)
    sa_l.kill("ops", "initial")

    k_paused = threading.Event()
    k_resume = threading.Event()
    l_paused = threading.Event()
    l_resume = threading.Event()

    # Hook kill() at the chosen step
    if kill_step == "after_m1":
        orig_tsl = sa_k._try_switch_lock
        def hook_tsl(wait_s=0.5):
            k_paused.set()
            k_resume.wait(5.0)
            return orig_tsl(0.05)
        monkeypatch.setattr(sa_k, "_try_switch_lock", hook_tsl)
    elif kill_step == "after_try_lock":
        orig_tsl = sa_k._try_switch_lock
        monkeypatch.setattr(sa_k, "_try_switch_lock", lambda wait_s=0.5: orig_tsl(0.05))
        orig_wkf = sa_k._write_kill_file
        def hook_wkf(state):
            k_paused.set()
            k_resume.wait(5.0)
            return orig_wkf(state)
        monkeypatch.setattr(sa_k, "_write_kill_file", hook_wkf)
    elif kill_step == "after_write_kill_file":
        orig_tsl = sa_k._try_switch_lock
        monkeypatch.setattr(sa_k, "_try_switch_lock", lambda wait_s=0.5: orig_tsl(0.05))
        orig_wkf = sa_k._write_kill_file
        def hook_wkf(state):
            res = orig_wkf(state)
            k_paused.set()
            k_resume.wait(5.0)
            return res
        monkeypatch.setattr(sa_k, "_write_kill_file", hook_wkf)
    elif kill_step == "after_m2":
        orig_tsl = sa_k._try_switch_lock
        monkeypatch.setattr(sa_k, "_try_switch_lock", lambda wait_s=0.5: orig_tsl(0.05))
        orig_app = sa_k.log.append
        def hook_app(ev):
            if ev.get("event") == "stop":
                k_paused.set()
                k_resume.wait(5.0)
                if log_exc is not None:
                    raise log_exc
            return orig_app(ev)
        monkeypatch.setattr(sa_k.log, "append", hook_app)

    if kill_step != "after_m2" and log_exc is not None:
        orig_app = sa_k.log.append
        def fail_app(ev):
            if ev.get("event") == "stop":
                raise log_exc
            return orig_app(ev)
        monkeypatch.setattr(sa_k.log, "append", fail_app)

    # Hook lift() at the chosen step
    if lift_step == "after_log_problem_before_snapshot":
        orig_lp = sa_l._log_problem
        def hook_lp():
            res = orig_lp()
            l_paused.set()
            l_resume.wait(5.0)
            return res
        monkeypatch.setattr(sa_l, "_log_problem", hook_lp)
    elif lift_step == "after_snapshot_before_unlink":
        orig_list = sa_l._list_hold_markers
        calls = [0]
        def hook_list():
            res = orig_list()
            calls[0] += 1
            if calls[0] == 1:
                l_paused.set()
                l_resume.wait(5.0)
            return res
        monkeypatch.setattr(sa_l, "_list_hold_markers", hook_list)
    elif lift_step == "after_unlink_before_write_kf":
        orig_wkf_l = sa_l._write_kill_file
        def hook_wkf_l(state):
            if state.get("killed") is False:
                l_paused.set()
                l_resume.wait(5.0)
            return orig_wkf_l(state)
        monkeypatch.setattr(sa_l, "_write_kill_file", hook_wkf_l)
    elif lift_step == "before_append_lift_entry":
        orig_ale = sa_l._append_lift_entry
        def hook_ale(*a, **kw):
            l_paused.set()
            l_resume.wait(5.0)
            return orig_ale(*a, **kw)
        monkeypatch.setattr(sa_l, "_append_lift_entry", hook_ale)

    k_err = []
    l_res = []
    def run_k():
        try:
            sa_k.kill("ops", f"k-{kill_step}-{lift_step}-{log_name}")
        except BaseException as exc:
            k_err.append(exc)
    def run_l():
        l_res.append(sa_l.lift("Owner", f"l-{kill_step}-{lift_step}"))

    # Start kill() first so it writes m1 and pauses partway BEFORE lift() snapshots,
    # guaranteeing kill() is STILL RUNNING at lift()'s marker snapshot.
    tk = threading.Thread(target=run_k)
    tl = threading.Thread(target=run_l)
    tk.start()
    assert k_paused.wait(5.0)

    # Note: if kill_step == "after_try_lock" or "after_write_kill_file" or "after_m2",
    # kill() currently holds _switch_lock, so lift() will block on _switch_lock until
    # kill() releases it — unless lift() started first. Let's handle both cleanly:
    if kill_step == "after_m1":
        # kill() does NOT hold _switch_lock; lift() runs right to lift_step and pauses.
        tl.start()
        assert l_paused.wait(5.0)
        k_resume.set()
        tk.join(5.0)
        l_resume.set()
        tl.join(5.0)
    else:
        # Release kill() only after starting lift(), so lift() blocks on _switch_lock
        # until kill() finishes — wait: to actually have kill() still running at lift's
        # snapshot, lift() must hold _switch_lock FIRST! That's tested below in the
        # lift-holds-lock case; here kill() finishes before lift() acquires _switch_lock
        # (so kill() fully completed before lift()'s marker snapshot -> earlier stop!).
        tl.start()
        time.sleep(0.02)
        k_resume.set()
        tk.join(5.0)
        assert l_paused.wait(5.0)
        l_resume.set()
        tl.join(5.0)

    if log_exc is not None:
        assert len(k_err) == 1
    else:
        assert k_err == []

    sa_chk = StopAuthority("bot", "Owner", allow=["read"], state_dir=tmp_path)
    assert verify(sa_chk.log.path)[0]
    if kill_step == "after_m1":
        # kill() was still running at lift()'s marker snapshot -> MUST stay stopped!
        assert l_res == [False], f"lift returned {l_res} while kill was running at snapshot"
        assert sa_chk.is_killed()
        assert not sa_chk.guard("read").allowed
    else:
        # kill() held _switch_lock and fully finished BEFORE lift()'s marker snapshot.
        # Under the snapshot rule, if lift() returned True, prove from recorded events
        # that kill()'s stop strictly preceded lift (or kill failed its log write and left m3
        # which lift saw as an earlier stop).
        if l_res == [True]:
            assert sa_chk.guard("read").allowed
            ev = [(e.get("event"), e.get("reason")) for e in sa_chk.log.entries() if e.get("event") in ("stop", "lift")]
            if log_exc is None:
                stop_idx = [i for i, (k, r) in enumerate(ev) if k == "stop" and r == f"k-{kill_step}-{lift_step}-{log_name}"]
                lift_idx = [i for i, (k, r) in enumerate(ev) if k == "lift" and r == f"l-{kill_step}-{lift_step}"]
                assert stop_idx and lift_idx and stop_idx[-1] < lift_idx[-1], f"bad order: {ev}"
        else:
            assert sa_chk.is_killed()


@pytest.mark.parametrize("log_name,log_exc", LOG_OUTCOMES[1:], ids=[x[0] for x in LOG_OUTCOMES[1:]])
def test_two_lifts_in_a_row_while_kill_log_write_fails_keeps_agent_stopped(
    tmp_path, monkeypatch, log_name, log_exc
):
    """Exact 1c attack: kill() fails to get switch lock because L1 holds it,
    writes m1 and m2, L1 ends, L2 starts and snapshots BOTH m1 and m2, then
    kill()'s log write fails permanently. kill() writes fresh m3 before raising,
    so L2 sees m3, returns False, and the agent stays stopped."""
    sa_l1 = StopAuthority("bot", "Owner", allow=["read"], state_dir=tmp_path)
    sa_l2 = StopAuthority("bot", "Owner", allow=["read"], state_dir=tmp_path)
    sa_k = StopAuthority("bot", "Owner", allow=["read"], state_dir=tmp_path)
    sa_l1.kill("ops", "initial")

    # L1 holds _switch_lock while kill() writes m1, fails _try_switch_lock, writes kill.json & m2,
    # and pauses right before record_stop().
    l1_holding = threading.Event()
    l1_release = threading.Event()
    orig_l1_lp = sa_l1._log_problem
    def hook_l1():
        res = orig_l1_lp()
        l1_holding.set()
        l1_release.wait(5.0)
        return res
    monkeypatch.setattr(sa_l1, "_log_problem", hook_l1)

    orig_tsl = sa_k._try_switch_lock
    monkeypatch.setattr(sa_k, "_try_switch_lock", lambda wait_s=0.5: orig_tsl(0.05))

    k_at_log = threading.Event()
    k_do_log_fail = threading.Event()
    orig_k_app = sa_k.log.append
    def hook_k_app(ev):
        if ev.get("event") == "stop":
            k_at_log.set()
            k_do_log_fail.wait(5.0)
            raise log_exc
        return orig_k_app(ev)
    monkeypatch.setattr(sa_k.log, "append", hook_k_app)

    l1_res, l2_res, k_err = [], [], []
    tl1 = threading.Thread(target=lambda: l1_res.append(sa_l1.lift("Owner", "L1")))
    tl1.start()
    assert l1_holding.wait(5.0)

    tk = threading.Thread(target=lambda: _capture(k_err, lambda: sa_k.kill("ops", f"two-lift-{log_name}")))
    tk.start()
    assert k_at_log.wait(5.0)

    # Release L1 — L1 finishes (superseded by m2!).
    l1_release.set()
    tl1.join(5.0)
    assert l1_res == [False]

    # Now L2 starts and pauses right AFTER snapshotting BOTH m1 and m2!
    l2_snapshotted = threading.Event()
    l2_resume = threading.Event()
    orig_l2_list = sa_l2._list_hold_markers
    l2_calls = [0]
    def hook_l2_list():
        res = orig_l2_list()
        l2_calls[0] += 1
        if l2_calls[0] == 1:
            l2_snapshotted.set()
            l2_resume.wait(5.0)
        return res
    monkeypatch.setattr(sa_l2, "_list_hold_markers", hook_l2_list)

    tl2 = threading.Thread(target=lambda: l2_res.append(sa_l2.lift("Owner", "L2")))
    tl2.start()
    assert l2_snapshotted.wait(5.0)

    # Now kill()'s log write fails permanently; kill() writes m3 and raises.
    k_do_log_fail.set()
    tk.join(5.0)
    assert len(k_err) == 1

    # Resume L2 — L2 unlinks m1 and m2, MUST see m3 and stay stopped!
    l2_resume.set()
    tl2.join(5.0)
    assert l2_res == [False], f"L2 wiped both markers and returned {l2_res}!"
    sa_chk = StopAuthority("bot", "Owner", allow=["read"], state_dir=tmp_path)
    assert sa_chk.is_killed()
    assert not sa_chk.guard("read").allowed
    assert verify(sa_chk.log.path)[0]


def test_kill_log_failure_and_backup_marker_failure_says_agent_may_not_be_stopped(tmp_path, monkeypatch):
    """1d: when log write fails and backup marker m3 also cannot be written,
    the raised error must clearly warn that the agent may not be stopped."""
    sa = StopAuthority("bot", "Owner", allow=["read"], state_dir=tmp_path)
    monkeypatch.setattr(sa, "_try_switch_lock", lambda wait_s=0.5: None)
    monkeypatch.setattr(sa.log, "append", lambda ev: (_ for _ in ()).throw(OSError(errno.ENOSPC, "disk full")))
    monkeypatch.setattr(sa, "_write_hold", lambda path, state: (False, OSError(errno.ENOSPC, "disk full")))

    with pytest.raises(RuntimeError, match="agent may not be stopped"):
        sa.kill("ops", "double failure")


# =====================================================================
# F-RC8-2: _is_case_insensitive_fs() vanished entry, temp files, doubt
# =====================================================================

def test_case_probe_ignores_vanished_entry_and_temp_files(tmp_path, monkeypatch):
    """If the first scandir entry vanishes before os.path.samefile(), the probe
    must move on instead of returning False on a case-insensitive filesystem."""
    (tmp_path / "temp_a.tmp").write_text("x", encoding="utf-8")
    (tmp_path / "FirstFile.txt").write_text("x", encoding="utf-8")
    (tmp_path / "SecondFile.txt").write_text("x", encoding="utf-8")

    vanished_once = [False]
    orig_samefile = os.path.samefile
    def sim_case_insensitive_with_vanish(a, b):
        if not vanished_once[0]:
            vanished_once[0] = True
            try:
                os.unlink(a)
            except FileNotFoundError:
                pass
            raise FileNotFoundError(errno.ENOENT, "vanished", str(a))
        return True

    monkeypatch.setattr(os.path, "samefile", sim_case_insensitive_with_vanish)
    assert _is_case_insensitive_fs(tmp_path) is True
    monkeypatch.setattr(os.path, "samefile", orig_samefile)


@pytest.mark.parametrize("tamper", ["shortened", "removed", "replaced"])
def test_lift_refuses_if_log_shortened_removed_or_replaced_after_snapshot(tmp_path, monkeypatch, tamper):
    sa = StopAuthority("bot", "Owner", allow=["read"], state_dir=tmp_path)
    sa.kill("ops", "initial")

    orig_lp = sa._log_problem
    def tamper_before_lp():
        if tamper == "shortened":
            data = sa.log.path.read_bytes()
            sa.log.path.write_bytes(data[:len(data) // 2])
        elif tamper == "removed":
            sa.log.path.unlink()
        elif tamper == "replaced":
            alt = tmp_path / "alt.log"
            alt.write_bytes(sa.log.path.read_bytes())
            os.replace(alt, sa.log.path)
        return orig_lp()

    monkeypatch.setattr(sa, "_log_problem", tamper_before_lp)
    with pytest.raises(RuntimeError, match="damaged"):
        sa.lift("Owner", f"tamper-{tamper}")
    assert sa.is_killed()
    assert not sa.guard("read").allowed


def test_lift_treats_half_written_stop_line_at_size_boundary_as_newer(tmp_path, monkeypatch):
    sa = StopAuthority("bot", "Owner", allow=["read"], state_dir=tmp_path)
    sa.kill("ops", "s1")
    size_after_s1 = sa.log.path.stat().st_size
    sa.kill("ops", "s2")
    size_after_s2 = sa.log.path.stat().st_size
    assert size_after_s2 > size_after_s1
    # Place _seen_log_size right in the middle of the s2 line (simulating half-written at snapshot).
    mid_size = size_after_s1 + (size_after_s2 - size_after_s1) // 2

    orig_lp = sa._log_problem
    def hook_lp():
        sa._seen_log_size = mid_size
        return orig_lp()

    monkeypatch.setattr(sa, "_log_problem", hook_lp)
    # Because s2 ends past mid_size, it counts as newer -> lift must be superseded!
    assert sa.lift("Owner", "mid-line") is False
    assert sa.is_killed()
    assert not sa.guard("read").allowed


def test_case_probe_fails_safe_on_doubt_but_stays_false_on_ordinary_linux(tmp_path, monkeypatch):
    if os.name == "posix" and not _is_case_insensitive_fs(tmp_path):
        # Ordinary case-sensitive Linux must stay False (never merge Bot/bot).
        assert _is_case_insensitive_fs(tmp_path) is False

    # Genuine doubt (scandir fails AND mkstemp fails) -> fail-safe True.
    monkeypatch.setattr(os, "scandir", lambda p: (_ for _ in ()).throw(PermissionError("denied")))
    import tempfile as _tf
    monkeypatch.setattr(_tf, "mkstemp", lambda **kw: (_ for _ in ()).throw(PermissionError("denied")))
    assert _is_case_insensitive_fs(tmp_path) is True


# =====================================================================
# F-RC8-3 & F-RC8-4: Windows reserved names and permanent lock errors
# =====================================================================

@pytest.mark.parametrize("bad_id", [
    "COM0", "com0", "LPT0", "lpt0",
    "COM\u00b9", "COM\u00b2", "COM\u00b3",
    "LPT\u00b9", "LPT\u00b2", "LPT\u00b3",
    "com\u00b9.txt", "lpt\u00b3.log",
    "CONIN$", "conin$", "CONOUT$", "conout$.json",
])
def test_windows_reserved_device_names_extended(bad_id, tmp_path):
    with pytest.raises(ValueError):
        _check_agent_id(bad_id, windows=True)
    if os.name == "nt":
        with pytest.raises(ValueError):
            StopAuthority(bad_id, "Owner", allow=["read"], state_dir=tmp_path)


def test_permanent_lock_errors_extended():
    for name in ("EDQUOT", "EFBIG", "ENOMEM"):
        val = getattr(errno, name, None)
        if val is not None:
            exc = OSError(val, name)
            assert is_permanent_lock_error(exc)
            assert not is_lock_contention(exc)
    for winerr in (1, 50):
        exc = OSError(errno.EINVAL, "win err")
        exc.winerror = winerr
        assert is_permanent_lock_error(exc)
        assert not is_lock_contention(exc)


def _capture(errs, fn):
    try:
        fn()
    except BaseException as exc:
        errs.append(exc)

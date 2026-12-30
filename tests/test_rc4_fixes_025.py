"""Permanent regression and fault-injection tests for 0.2.5 RC4 fixes.

Covers:
  - F-RC3-1: strict marker and temp-file name matching (no cross-agent collisions)
  - F-RC3-2: lift() order (no false 'lift' on error/crash, no moment allowed before
    'lift' is durably logged, clean rollback and recovery if final log write fails)
  - Directory, FIFO, symlink, dangling symlink, and unreadable (0o000) marker items
  - Single-fault injection at every file operation in kill() and lift(), verifying
    agent state safety, log truthfulness, and owner recovery each time.

Key F-RC3-1 and F-RC3-2 tests fail on 4ce9179 (RC3) and pass on RC4.
"""
from __future__ import annotations

import errno
import json
import os
import stat
import time
from pathlib import Path
from unittest import mock

import pytest

from stop_authority import StopAuthority
from stop_authority.log import verify

VALID_ID_1 = "00176704000000000000-1234-0123456789abcdef0123456789abcdef"
VALID_ID_2 = "00176704000000000001-1234-fedcba9876543210fedcba9876543210"


def _g(d: Path, agent_id: str = "bot", owner: str = "Owner") -> StopAuthority:
    return StopAuthority(agent_id, owner, allow=["ping"], state_dir=d)


# =====================================================================
# F-RC3-1: Cross-agent marker and temp-file isolation
# =====================================================================

@pytest.mark.parametrize("other_id", [
    "bot.stop.hold.x",
    "bot.stop.hold",
    f"bot.stop.hold.{VALID_ID_1}",
    "bot2",
    "bot.kill.x",
])
def test_cross_agent_id_pairs_never_collide_or_delete_files(tmp_path, other_id):
    g1 = _g(tmp_path, agent_id="bot")
    g2 = _g(tmp_path, agent_id=other_id)

    # g2 runs normally (creates log) and is never killed.
    assert g2.guard("ping").allowed
    assert g2.log.path.exists()
    assert not g1.is_killed(), f"bot falsely stopped by {other_id}"
    assert g1.guard("ping").allowed

    # g1.lift() must never delete any of g2's files.
    assert g1.lift("Owner", "lift bot") is True
    assert g2.log.path.exists(), f"bot.lift() deleted {other_id}'s log"

    # g2.kill() must not stop g1, and g1.lift() must not remove g2's stop.
    g2.kill("ops", "stop other")
    assert g2.is_killed()
    assert not g1.is_killed(), f"bot falsely stopped by {other_id}.kill()"
    assert g1.lift("Owner", "lift bot again") is True
    assert g2.is_killed(), f"bot.lift() cleared {other_id}'s stop"
    assert g2.log.path.exists()
    assert g2.kill_file.exists()

    # g1.kill() must not stop g2 after g2 lifts.
    assert g2.lift("Owner", "lift other") is True
    assert not g2.is_killed()
    g1.kill("ops", "stop bot")
    assert g1.is_killed()
    assert not g2.is_killed()
    assert g1.lift("Owner", "recover bot") is True
    assert not g1.is_killed()


def test_marker_name_matcher_accepts_only_exact_legacy_and_valid_ids(tmp_path):
    g = _g(tmp_path, agent_id="bot")
    # Valid
    for good in [
        "bot.stop.hold",
        f"bot.stop.hold.{VALID_ID_1}",
        "bot.stop.hold.1-2-00000000000000000000000000000000",
    ]:
        assert g._is_hold_marker_name(good), f"should accept {good}"
    # Invalid
    for bad in [
        "bot.stop.hold.",
        "bot.stop.hold.x",
        "bot.stop.hold.isdir",
        "bot.stop.hold.x.log.jsonl",
        f"bot.stop.hold.{VALID_ID_1}.log.jsonl",
        f"bot.stop.hold.{VALID_ID_1}.kill.json",
        f"bot.stop.hold.{VALID_ID_1}.stop.hold",
        "bot.stop.hold.123-456-0123456789ABCDEF0123456789ABCDEF",  # uppercase hex
        "bot.stop.hold.123-456-0123456789abcdef0123456789abcde",   # 31 hex chars
        "bot.stop.hold.123-456-0123456789abcdef0123456789abcdef0", # 33 hex chars
        "bot.stop.hold.abc-456-0123456789abcdef0123456789abcdef",  # non-digit ns
        "bot2.stop.hold",
    ]:
        assert not g._is_hold_marker_name(bad), f"should reject {bad}"
    if g._case_insensitive:
        assert g._is_hold_marker_name("Bot.stop.hold")
    else:
        assert not g._is_hold_marker_name("Bot.stop.hold")


def test_stale_temp_cleanup_never_deletes_other_agent_or_non_regular_files(tmp_path):
    g = _g(tmp_path, agent_id="bot")
    old_mtime = time.time() - 3600

    # Own stale regular temp file -> MUST be cleaned up.
    own_tmp = tmp_path / ".bot.kill.ab12_cd3.tmp"
    own_tmp.write_text("{}")
    os.utime(own_tmp, (old_mtime, old_mtime))

    # Another agent 'bot.kill.x' stale temp file -> MUST NOT be deleted.
    other_tmp = tmp_path / ".bot.kill.x.kill.ef45gh67.tmp"
    other_tmp.write_text("{}")
    os.utime(other_tmp, (old_mtime, old_mtime))

    # Symlink and directory matching pattern -> MUST NOT be deleted.
    outside = tmp_path / "keep.txt"
    outside.write_text("keep")
    sym_tmp = tmp_path / ".bot.kill.sym12345.tmp"
    sym_tmp.symlink_to(outside)
    dir_tmp = tmp_path / ".bot.kill.dir12345.tmp"
    dir_tmp.mkdir()
    os.utime(dir_tmp, (old_mtime, old_mtime))

    g._cleanup_stale_temps(max_age_s=60.0)

    assert not own_tmp.exists(), "own stale temp file should be cleaned"
    assert other_tmp.exists(), "another agent's temp file was deleted"
    assert sym_tmp.is_symlink() and outside.read_text() == "keep"
    assert dir_tmp.is_dir()


def test_case_distinct_agent_ids_isolated_on_case_sensitive_fs(tmp_path):
    # Skip if tmp_path is on a case-insensitive filesystem (e.g. macOS default).
    probe = tmp_path / "CaseProbe"
    probe.write_text("1")
    if (tmp_path / "caseprobe").exists():
        pytest.skip("filesystem is case-insensitive")
    probe.unlink()

    g_upper = _g(tmp_path, agent_id="Bot")
    g_lower = _g(tmp_path, agent_id="bot")
    g_upper.kill("ops", "stop Bot")
    assert g_upper.is_killed()
    assert not g_lower.is_killed()
    assert g_lower.lift("Owner", "lift bot") is True
    assert g_upper.is_killed()


# =====================================================================
# Special marker items: directory, symlink, FIFO, unreadable (0o000)
# =====================================================================

@pytest.mark.parametrize("marker_name", ["bot.stop.hold", f"bot.stop.hold.{VALID_ID_1}"])
def test_directory_marker_fails_closed_no_false_lift_and_recovers(tmp_path, marker_name):
    g = _g(tmp_path)
    g.kill("ops", "s1")
    orig_markers = g._list_hold_markers()
    assert len(orig_markers) == 1

    dir_marker = tmp_path / marker_name
    dir_marker.mkdir()

    assert g.is_killed()
    assert not g.guard("ping").allowed
    with pytest.raises(IsADirectoryError) as exc_info:
        g.lift("Owner", "try lift with dir marker")
    assert "directory" in str(exc_info.value).lower()
    assert "remove" in str(exc_info.value).lower()

    # Nothing changed: original marker still present, kill.json still stopped, no 'lift' in log.
    assert dir_marker.is_dir()
    assert all(m.exists() for m in orig_markers)
    assert g.is_killed()
    events = [e.get("event") for e in g.log.entries()]
    assert "lift" not in events
    assert verify(g.log.path)[0]

    # Recovery: remove directory, then lift succeeds.
    dir_marker.rmdir()
    assert g.lift("Owner", "recover") is True
    assert not g.is_killed()
    assert g.guard("ping").allowed


def test_symlink_dangling_symlink_fifo_and_unreadable_valid_markers(tmp_path):
    sd = tmp_path / "state"
    sd.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("keep me")
    g = _g(sd)

    (sd / f"bot.stop.hold.{VALID_ID_1}").symlink_to(outside)
    (sd / f"bot.stop.hold.{VALID_ID_2}").symlink_to(tmp_path / "missing_target")
    unreadable = sd / "bot.stop.hold"
    unreadable.write_text("{}")
    unreadable.chmod(0o000)

    assert g.is_killed()
    assert not g.guard("ping").allowed
    assert g.lift("Owner", "clear special markers") is True
    assert not g.is_killed()
    assert outside.exists() and outside.read_text() == "keep me"

    if hasattr(os, "mkfifo"):
        fifo = sd / f"bot.stop.hold.{VALID_ID_1}"
        os.mkfifo(fifo)
        assert g.is_killed()
        # _restore_kill_file_from_markers must never block trying to open a FIFO.
        t0 = time.monotonic()
        g._restore_kill_file_from_markers({fifo})
        assert time.monotonic() - t0 < 1.0
        assert g.lift("Owner", "clear fifo") is True
        assert not fifo.exists()
        assert not g.is_killed()


# =====================================================================
# F-RC3-2: No false 'lift' on error/crash & no moment allowed before log
# =====================================================================

def test_partial_unlink_failure_no_false_lift_and_recovers(tmp_path):
    g = _g(tmp_path)
    (tmp_path / f"bot.stop.hold.{VALID_ID_1}").write_text("{}")
    (tmp_path / f"bot.stop.hold.{VALID_ID_2}").write_text("{}")

    orig_unlink = Path.unlink
    failed_target = [None]
    calls = [0]

    def flaky_unlink(self, *a, **kw):
        calls[0] += 1
        if failed_target[0] is None and calls[0] == 2:
            failed_target[0] = self
        if self == failed_target[0]:
            raise PermissionError("injected unlink fail")
        return orig_unlink(self, *a, **kw)

    with mock.patch.object(Path, "unlink", flaky_unlink):
        with pytest.raises(PermissionError):
            g.lift("Owner", "partial")

    assert g.is_killed()
    assert not g.guard("ping").allowed
    events = [e.get("event") for e in g.log.entries()]
    assert "lift" not in events
    assert verify(g.log.path)[0]
    assert len(g._list_hold_markers()) == 1

    # Owner recovers cleanly once permission issue is gone.
    assert g.lift("Owner", "recover") is True
    assert not g.is_killed()


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="Windows chmod cannot make a folder read-only; folder access is controlled by Windows ACLs")
def test_readonly_state_dir_failed_lift_writes_no_false_lift(tmp_path):
    g = _g(tmp_path)
    g.kill("ops", "s1")
    for m in g._list_hold_markers():
        m.unlink()  # simulate 0.2.4 state (kill.json + log, no marker)
    tmp_path.chmod(0o555)
    try:
        with pytest.raises(PermissionError):
            g.lift("Owner", "lift in ro dir")
        assert g.is_killed()
        events = [e.get("event") for e in g.log.entries()]
        assert "lift" not in events
        assert verify(g.log.path)[0]
    finally:
        tmp_path.chmod(0o755)

    assert g.lift("Owner", "recover") is True
    assert not g.is_killed()


def test_crash_during_write_kill_file_leaves_no_false_lift(tmp_path):
    class Crash(BaseException):
        pass

    g = _g(tmp_path)
    g.kill("ops", "s1")
    with mock.patch.object(g, "_write_kill_file", side_effect=Crash("boom")):
        with pytest.raises(Crash):
            g.lift("Owner", "lift1")

    g2 = _g(tmp_path)
    assert g2.is_killed()
    events = [e.get("event") for e in g2.log.entries()]
    assert "lift" not in events
    assert verify(g2.log.path)[0]
    # Even if kill.json is deleted afterward, log still says stopped!
    g2.kill_file.unlink()
    assert g2.is_killed()
    assert not g2.guard("ping").allowed
    # Owner recovers cleanly.
    assert g2.lift("Owner", "recover") is True
    assert not g2.is_killed()


@pytest.mark.parametrize("scenario", [
    "normal_stop_in_log",
    "crashed_kill_no_stop_in_log",
    "v024_kill_json_no_log",
    "manual_marker_no_kill_json_no_log",
])
def test_never_allowed_before_lift_is_recorded_in_log(tmp_path, scenario):
    """At every point during lift() before log.append('lift') completes,
    is_killed() must be True and guard() must deny -- even when the log
    had no prior 'stop' entry."""
    g = _g(tmp_path)
    if scenario == "normal_stop_in_log":
        g.kill("ops", "s1")
    elif scenario == "crashed_kill_no_stop_in_log":
        with mock.patch("stop_authority.leak.record_stop", side_effect=RuntimeError("crash")):
            with pytest.raises(RuntimeError):
                g.kill("ops", "s1")
        assert not g.log.path.exists()
    elif scenario == "v024_kill_json_no_log":
        g.kill_file.write_text(json.dumps({"killed": True, "by": "ops", "reason": "024", "ts": 1.0}))
        assert not g.log.path.exists()
    elif scenario == "manual_marker_no_kill_json_no_log":
        (tmp_path / "bot.stop.hold").write_text("manual")
        assert not g.kill_file.exists()
        assert not g.log.path.exists()

    observations = []
    orig_wkf = g._write_kill_file
    orig_append = g.log.append

    def spy_wkf(state):
        orig_wkf(state)
        if state.get("killed") is False:
            # Right after kill.json says killed: False, BEFORE log.append('lift')!
            probe = _g(tmp_path)
            observations.append(("after_wkf_is_killed", probe.is_killed()))
            observations.append(("after_wkf_guard", probe.guard("ping").allowed))

    def spy_append(ev):
        if ev.get("event") == "lift":
            # Immediately before writing 'lift' to log.jsonl
            probe = _g(tmp_path)
            observations.append(("before_log_is_killed", probe.is_killed()))
        return orig_append(ev)

    with mock.patch.object(g, "_write_kill_file", side_effect=spy_wkf), \
         mock.patch.object(g.log, "append", side_effect=spy_append):
        assert g.lift("Owner", "lift") is True

    assert ("after_wkf_is_killed", True) in observations, observations
    assert ("after_wkf_guard", False) in observations, observations
    assert ("before_log_is_killed", True) in observations, observations
    # After lift() returns, agent is allowed.
    assert not g.is_killed()
    assert g.guard("ping").allowed
    assert verify(g.log.path)[0]


@pytest.mark.parametrize("with_prior_stop_in_log", [True, False])
@pytest.mark.parametrize("rollback_also_fails", [False, True])
def test_final_log_write_failure_keeps_agent_stopped_and_recoverable(
    tmp_path, with_prior_stop_in_log, rollback_also_fails
):
    g = _g(tmp_path)
    if with_prior_stop_in_log:
        g.kill("ops", "s1")
    else:
        g.kill_file.write_text(json.dumps({"killed": True, "by": "ops", "reason": "no-log", "ts": 1.0}))

    orig_append = g.log.append

    def fail_lift_append(ev):
        if ev.get("event") == "lift":
            raise OSError(errno.ENOSPC, "No space left on device")
        return orig_append(ev)

    if rollback_also_fails:
        orig_wkf = g._write_kill_file
        wkf_calls = [0]

        def fail_rollback_wkf(state):
            wkf_calls[0] += 1
            if wkf_calls[0] >= 2:
                raise OSError(errno.ENOSPC, "No space left on device")
            return orig_wkf(state)

        with mock.patch.object(g.log, "append", side_effect=fail_lift_append), \
             mock.patch.object(g, "_write_kill_file", side_effect=fail_rollback_wkf), \
             mock.patch.object(g, "_write_stop_in_place", side_effect=OSError(errno.ENOSPC, "full")):
            with pytest.raises(RuntimeError) as exc_info:
                g.lift("Owner", "try lift")
    else:
        with mock.patch.object(g.log, "append", side_effect=fail_lift_append):
            with pytest.raises(RuntimeError) as exc_info:
                g.lift("Owner", "try lift")

    assert "stays stopped" in str(exc_info.value).lower()
    assert "lift again" in str(exc_info.value).lower()

    # 1. Agent state is safe (stopped).
    g2 = _g(tmp_path)
    assert g2.is_killed()
    assert not g2.guard("ping").allowed
    if not rollback_also_fails:
        kf = json.loads(g2.kill_file.read_text())
        assert kf.get("killed") is True

    # 2. Log tells the truth (valid chain, no 'lift').
    if g2.log.path.exists():
        assert verify(g2.log.path)[0]
        assert "lift" not in [e.get("event") for e in g2.log.entries()]

    # 3. Owner recovers cleanly once disk/log is writable.
    assert g2.lift("Owner", "recover") is True
    assert not g2.is_killed()
    assert g2.guard("ping").allowed


# =====================================================================
# Single-fault injection at EVERY file operation in kill() and lift()
# =====================================================================

@pytest.mark.parametrize("fault", [
    "write_hold_open_enospc",
    "write_hold_write_enospc",
    "switch_lock_busy",
    "wkf_mkstemp_enospc",
    "wkf_fsync_eio",
    "wkf_replace_eacces",
    "both_kill_writes_fail",
    "record_stop_enospc",
    "prune_old_marker_eacces",
])
def test_fault_injection_every_kill_file_op(tmp_path, fault):
    g = _g(tmp_path)
    # Seed an old marker for the prune test.
    if fault == "prune_old_marker_eacces":
        (tmp_path / f"bot.stop.hold.{VALID_ID_1}").write_text("{}")

    expect_raise = fault in ("both_kill_writes_fail", "record_stop_enospc")
    orig_open = os.open
    orig_write = os.write
    orig_fsync = os.fsync
    orig_replace = os.replace
    orig_unlink = Path.unlink
    orig_append = g.log.append

    ctx = None
    if fault == "write_hold_open_enospc":
        def bad_open(p, *a, **kw):
            if ".stop.hold." in str(p):
                raise OSError(errno.ENOSPC, "full")
            return orig_open(p, *a, **kw)
        ctx = mock.patch("os.open", side_effect=bad_open)
    elif fault == "write_hold_write_enospc":
        marker_fds = set()

        def track_open(p, *a, **kw):
            fd = orig_open(p, *a, **kw)
            if ".stop.hold." in str(p):
                marker_fds.add(fd)
            else:
                marker_fds.discard(fd)
            return fd

        def bad_marker_write(fd, data):
            if fd in marker_fds:
                raise OSError(errno.ENOSPC, "full")
            return orig_write(fd, data)

        ctx = mock.patch.object(os, "write", side_effect=bad_marker_write)
        marker_open = mock.patch.object(os, "open", side_effect=track_open)
    elif fault == "switch_lock_busy":
        ctx = mock.patch.object(g, "_try_switch_lock", return_value=None)
    elif fault == "wkf_mkstemp_enospc":
        ctx = mock.patch("tempfile.mkstemp", side_effect=OSError(errno.ENOSPC, "full"))
    elif fault == "wkf_fsync_eio":
        fsync_calls = [0]
        def bad_fsync(fd):
            fsync_calls[0] += 1
            if fsync_calls[0] == 1:
                raise OSError(errno.EIO, "io error")
            return orig_fsync(fd)
        ctx = mock.patch("os.fsync", side_effect=bad_fsync)
    elif fault == "wkf_replace_eacces":
        ctx = mock.patch("os.replace", side_effect=PermissionError("replace denied"))
    elif fault == "both_kill_writes_fail":
        ctx = mock.patch.multiple(
            g,
            _write_kill_file=mock.Mock(side_effect=OSError(errno.ENOSPC, "full")),
            _write_stop_in_place=mock.Mock(side_effect=OSError(errno.ENOSPC, "full")),
        )
    elif fault == "record_stop_enospc":
        def bad_append(ev):
            if ev.get("event") == "stop":
                raise OSError(errno.ENOSPC, "full")
            return orig_append(ev)
        ctx = mock.patch.object(g.log, "append", side_effect=bad_append)
    elif fault == "prune_old_marker_eacces":
        def bad_unlink(self, *a, **kw):
            if self.name == f"bot.stop.hold.{VALID_ID_1}":
                raise PermissionError("prune denied")
            return orig_unlink(self, *a, **kw)
        ctx = mock.patch.object(Path, "unlink", bad_unlink)

    if fault == "write_hold_write_enospc":
        from contextlib import ExitStack
        stack = ExitStack()
        stack.enter_context(marker_open)
        stack.enter_context(ctx)
        ctx = stack

    with ctx:
        if expect_raise:
            with pytest.raises(OSError):
                g.kill("ops", fault)
        else:
            g.kill("ops", fault)

    # Check 1: Agent state is safe (stopped).
    g2 = _g(tmp_path)
    assert g2.is_killed(), f"agent not stopped after kill fault {fault}"
    assert not g2.guard("ping").allowed

    # Check 2: Log tells the truth and chain verifies.
    if g2.log.path.exists():
        assert verify(g2.log.path)[0]
        if not expect_raise:
            assert "stop" in [e.get("event") for e in g2.log.entries()]

    # Check 3: Owner can recover cleanly.
    assert g2.lift("Owner", f"recover-{fault}") is True
    assert not g2.is_killed()
    assert g2.guard("ping").allowed


@pytest.mark.parametrize("fault", [
    "step1_scandir_eacces",
    "step4_unlink_eacces",
    "step5_scandir_eacces",
    "step6_mkstemp_enospc",
    "step6_fsync_eio",
    "step6_replace_eacces",
    "step7_scandir_eacces",
    "step7_log_append_enospc",
    "step7_superseded_log_append_enospc",
])
def test_fault_injection_every_lift_file_op(tmp_path, fault):
    g = _g(tmp_path)
    g.kill("ops", "initial")

    orig_list = g._list_hold_markers
    orig_unlink = Path.unlink
    orig_append = g.log.append
    list_calls = [0]

    if fault == "step1_scandir_eacces":
        def f1():
            raise PermissionError("step1")
        ctx = mock.patch.object(g, "_list_hold_markers", side_effect=f1)
    elif fault == "step4_unlink_eacces":
        def bad_unlink(self, *a, **kw):
            if ".stop.hold" in self.name:
                raise PermissionError("step4")
            return orig_unlink(self, *a, **kw)
        ctx = mock.patch.object(Path, "unlink", bad_unlink)
    elif fault == "step5_scandir_eacces":
        def f5():
            list_calls[0] += 1
            if list_calls[0] == 2:
                raise PermissionError("step5")
            return orig_list()
        ctx = mock.patch.object(g, "_list_hold_markers", side_effect=f5)
    elif fault == "step6_mkstemp_enospc":
        ctx = mock.patch("tempfile.mkstemp", side_effect=OSError(errno.ENOSPC, "full"))
    elif fault == "step6_fsync_eio":
        orig_fsync = os.fsync
        def bad_fsync(fd):
            raise OSError(errno.EIO, "io")
        ctx = mock.patch("os.fsync", side_effect=bad_fsync)
    elif fault == "step6_replace_eacces":
        ctx = mock.patch("os.replace", side_effect=PermissionError("replace"))
    elif fault == "step7_scandir_eacces":
        def f7():
            list_calls[0] += 1
            if list_calls[0] == 3:
                raise PermissionError("step7")
            return orig_list()
        ctx = mock.patch.object(g, "_list_hold_markers", side_effect=f7)
    elif fault == "step7_log_append_enospc":
        def bad_append(ev):
            if ev.get("event") == "lift":
                raise OSError(errno.ENOSPC, "full")
            return orig_append(ev)
        ctx = mock.patch.object(g.log, "append", side_effect=bad_append)
    elif fault == "step7_superseded_log_append_enospc":
        def f_sup():
            list_calls[0] += 1
            if list_calls[0] == 2:
                # Inject a newer stop right before step 5 check.
                (tmp_path / f"bot.stop.hold.{VALID_ID_2}").write_text(
                    json.dumps({"killed": True, "by": "ops2", "reason": "newer", "scope": ["all"], "ts": time.time()})
                )
            return orig_list()
        def bad_sup_append(ev):
            if ev.get("event") == "lift_superseded":
                raise OSError(errno.ENOSPC, "full")
            return orig_append(ev)
        ctx = mock.patch.multiple(
            g,
            _list_hold_markers=mock.Mock(side_effect=f_sup),
        )
        # Apply nested patch for log.append below.
        with ctx, mock.patch.object(g.log, "append", side_effect=bad_sup_append):
            with pytest.raises(OSError):
                g.lift("Owner", fault)
        ctx = None

    if ctx is not None:
        with ctx:
            with pytest.raises((OSError, RuntimeError)):
                g.lift("Owner", fault)

    # Check 1: Agent state is safe (stopped).
    g2 = _g(tmp_path)
    assert g2.is_killed(), f"agent not stopped after lift fault {fault}"
    assert not g2.guard("ping").allowed

    # Check 2: Log tells the truth (valid chain, NO false 'lift').
    assert verify(g2.log.path)[0]
    events = [e.get("event") for e in g2.log.entries()]
    assert "lift" not in events, f"false 'lift' logged after fault {fault}: {events}"

    # Check 3: Owner can recover cleanly.
    assert g2.lift("Owner", f"recover-{fault}") is True
    assert not g2.is_killed()
    assert g2.guard("ping").allowed

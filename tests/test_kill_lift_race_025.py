"""Regression tests: kill() and lift() at the same time must not tear the kill file
or leave the kill file and the log disagreeing. Fails on 5b76f8a and earlier."""
import json
import multiprocessing as mp
import os
import stat
from pathlib import Path

import pytest

from stop_authority import StopAuthority
from stop_authority.log import verify

TRIALS = 150


def _killer(d, barrier, q):
    import time
    sa = StopAuthority("bot", "Owner", allow=["read"], state_dir=d)
    barrier.wait()
    sa.kill("anyone", "race")
    q.put(("kill", time.time()))


def _lifter(d, barrier, q):
    import time
    sa = StopAuthority("bot", "Owner", allow=["read"], state_dir=d)
    barrier.wait()
    try:
        sa.lift("Owner")
        q.put(("lift", time.time()))
    except Exception as exc:  # reported to the parent
        q.put(("lift raised " + type(exc).__name__, time.time()))


def _race(tmp_path, initial_stopped, trials):
    out = dict(unreadable=0, disagree=0, log_broken=0, kill_last_allowed=0, lift_raised=0, leftover_tmp=0)
    for t in range(trials):
        d = tmp_path / f"t{t}"
        d.mkdir()
        sa = StopAuthority("bot", "Owner", allow=["read"], state_dir=d)
        if initial_stopped:
            sa.kill("anyone", "initial")
        barrier = mp.Barrier(2)
        q = mp.Queue()
        ps = [mp.Process(target=_killer, args=(str(d), barrier, q)),
              mp.Process(target=_lifter, args=(str(d), barrier, q))]
        for p in ps:
            p.start()
        for p in ps:
            p.join()
        ev = sorted([q.get(), q.get()], key=lambda x: x[1])
        if ev[-1][0].startswith("lift raised") or ev[0][0].startswith("lift raised"):
            out["lift_raised"] += 1
        s2 = StopAuthority("bot", "Owner", allow=["read"], state_dir=d)
        try:
            kf = json.loads(s2.kill_file.read_text()).get("killed")
        except ValueError:
            out["unreadable"] += 1
            kf = None
        if not verify(s2.log.path)[0]:
            out["log_broken"] += 1
            continue
        sl = [e.get("event") for e in s2.log.entries() if e.get("event") in ("stop", "lift")]
        last = sl[-1] if sl else None
        if kf is False and last == "stop" or kf is True and last == "lift":
            out["disagree"] += 1
        if ev[-1][0] == "kill" and s2.guard("read").allowed:
            out["kill_last_allowed"] += 1
        if any(p.name.endswith(".tmp") for p in d.iterdir()):
            out["leftover_tmp"] += 1
    return out


@pytest.mark.skipif(os.name != "posix", reason="uses fork timing; the lock itself is tested elsewhere")
@pytest.mark.parametrize("initial_stopped", [True, False], ids=["starts-stopped", "starts-allowed"])
def test_kill_and_lift_at_the_same_time_keep_kill_file_and_log_consistent(tmp_path, initial_stopped):
    out = _race(tmp_path, initial_stopped, TRIALS)
    assert out["unreadable"] == 0, out
    assert out["disagree"] == 0, out
    assert out["log_broken"] == 0, out
    assert out["kill_last_allowed"] == 0, out
    assert out["lift_raised"] == 0, out
    assert out["leftover_tmp"] == 0, out


def test_kill_file_mode_is_the_usual_mode(tmp_path):
    sa = StopAuthority("bot", "Owner", allow=["read"], state_dir=tmp_path)
    sa.kill("anyone")
    mask = os.umask(0)
    os.umask(mask)
    assert stat.S_IMODE(sa.kill_file.stat().st_mode) == 0o666 & ~mask
    sa.lift("Owner")
    assert stat.S_IMODE(sa.kill_file.stat().st_mode) == 0o666 & ~mask
    other = tmp_path / "plain.txt"
    other.write_text("x")
    assert stat.S_IMODE(other.stat().st_mode) == stat.S_IMODE(sa.kill_file.stat().st_mode)

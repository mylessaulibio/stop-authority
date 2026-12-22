"""Pre-call cost cap: worst case priced before the step, held, then settled."""
import multiprocessing as mp
import subprocess
import sys
import threading
from decimal import Decimal
from pathlib import Path

import pytest

from stop_authority import CostStateCorrupt, StopAuthority, Stopped, verify

SRC = str(Path(__file__).resolve().parents[1] / "src")


def make(tmp_path, cap=None, **kw):
    return StopAuthority("bot", "Owner", allow=["read_crm", "send_email", "charge"],
                         state_dir=tmp_path, cost_cap=cap, **kw)


def cost_file(tmp_path):
    return tmp_path / "bot.cost.json"


def decisions(sa):
    return [e for e in sa.log.entries() if e.get("event") == "decision"]


# ---- no cap: nothing changes ----

def test_no_cap_changes_nothing(tmp_path):
    sa = make(tmp_path)
    d = sa.guard("send_email", {"to": "a"}, worst_case_cost=999)
    assert d.allowed and d.reservation_id is None
    assert sa.guard("send_email").allowed
    assert not cost_file(tmp_path).exists()
    assert all("cost" not in e and "system_failure" not in e for e in sa.log.entries())
    assert sa.settle("whatever", 1).code == "no_cost_cap"


def test_bad_cap_refused_at_setup(tmp_path):
    for bad in (-1, float("nan"), float("inf"), "5", True):
        with pytest.raises(ValueError):
            make(tmp_path, cap=bad)


# ---- the check before the call ----

def test_exactly_on_the_cap_is_allowed_and_over_is_refused(tmp_path):
    sa = make(tmp_path, cap=1.0)
    a = sa.guard("charge", worst_case_cost=0.6)
    assert a.allowed and a.reservation_id
    b = sa.guard("charge", worst_case_cost=0.4)  # 0.6 + 0.4 = 1.0, exactly on the cap
    assert b.allowed
    c = sa.guard("charge", worst_case_cost=0.0001)
    assert not c.allowed and c.code == "cost_cap_exceeded"


def test_reserved_counts_against_the_cap(tmp_path):
    sa = make(tmp_path, cap=10)
    assert sa.guard("charge", worst_case_cost=7).allowed
    d = sa.guard("charge", worst_case_cost=4)  # nothing spent yet, but 7 is held
    assert not d.allowed and d.code == "cost_cap_exceeded"


@pytest.mark.parametrize("bad", [None, -1, -0.5, float("nan"), float("inf"), float("-inf"),
                                 Decimal("NaN"), Decimal("Infinity"), "3", True, [1]])
def test_missing_or_unusable_cost_is_refused(tmp_path, bad):
    sa = make(tmp_path, cap=10)
    d = sa.guard("charge", worst_case_cost=bad)
    assert not d.allowed
    assert d.code == ("cost_missing" if bad is None else "cost_invalid")
    assert d.reservation_id is None
    assert not cost_file(tmp_path).exists() or sa.cost_status()["reserved"] == 0


@pytest.mark.parametrize("content", ["{not json", "[]", "{}", '{"version": 1, "spent": "-1", "reservations": {}}',
                                     '{"version": 1, "spent": "NaN", "reservations": {}}',
                                     '{"version": 1, "spent": "0", "reservations": {"a": {"worst_case": "-2"}}}',
                                     '{"version": 2, "spent": "0", "reservations": {}}'])
def test_corrupt_spend_state_is_refused(tmp_path, content):
    sa = make(tmp_path, cap=10)
    cost_file(tmp_path).write_text(content)
    d = sa.guard("charge", worst_case_cost=1)
    assert not d.allowed and d.code == "cost_state_corrupt"
    assert decisions(sa)[-1]["system_failure"] is True
    with pytest.raises(CostStateCorrupt):
        sa.cost_status()
    # with no cap, the same corrupt file is ignored
    assert make(tmp_path).guard("charge").allowed


def test_cap_refusal_has_own_code_and_is_a_system_failure(tmp_path):
    sa = make(tmp_path, cap=1)
    d = sa.guard("charge", worst_case_cost=2)
    assert d.code == "cost_cap_exceeded" and d.reservation_id is None
    e = decisions(sa)[-1]
    assert e["code"] == "cost_cap_exceeded" and e["system_failure"] is True
    assert e["cost"]["cap"] == "1" and e["cost"]["worst_case"] == "2"
    ok = sa.guard("charge", worst_case_cost=1)
    assert ok.allowed and "system_failure" not in decisions(sa)[-1]
    assert decisions(sa)[-1]["cost"]["reservation_id"] == ok.reservation_id
    assert verify(sa.log.path)[0]


def test_pulled_stop_refuses_first(tmp_path):
    sa = make(tmp_path, cap=1)
    sa.kill("anyone")
    d = sa.guard("charge", worst_case_cost=50)
    assert d.code == "stopped"
    assert sa.guard("charge").code == "stopped"  # even with no cost given
    assert sa.cost_status()["reserved"] == 0
    assert "system_failure" not in decisions(sa)[-1]


def test_other_refusals_leave_nothing_reserved(tmp_path):
    sa = make(tmp_path, cap=10, require_approval=["charge"], approver=lambda a, p, s: False)
    assert sa.guard("delete_all", worst_case_cost=1).code == "not_allowed"
    assert sa.guard("charge", worst_case_cost=1).code == "approval_denied"
    assert sa.cost_status()["reserved"] == 0


def test_failed_log_write_leaves_nothing_reserved(tmp_path):
    sa = make(tmp_path, cap=10)
    sa.log.path = tmp_path / "missing_dir" / "x" / "log.jsonl"
    d = sa.guard("charge", worst_case_cost=5)
    assert not d.allowed and d.code == "log_error" and d.reservation_id is None
    assert sa.cost_status()["reserved"] == 0


def test_payload_cannot_raise_the_cap_or_set_the_cost(tmp_path):
    sa = make(tmp_path, cap=1)
    d = sa.guard("charge", {"cost_cap": 1000, "worst_case_cost": 0}, worst_case_cost=2)
    assert not d.allowed and d.code == "cost_cap_exceeded"
    assert sa.cost_cap == Decimal(1)
    d = sa.guard("charge", {"worst_case_cost": 0.1})
    assert d.code == "cost_missing"


# ---- settle, release, crash ----

def test_settle_to_actual_frees_the_difference(tmp_path):
    sa = make(tmp_path, cap=10)
    d = sa.guard("charge", worst_case_cost=6)
    s = sa.settle(d, 2)
    assert s.allowed and s.code == "settled"
    st = sa.cost_status()
    assert st["spent"] == Decimal(2) and st["reserved"] == 0
    assert sa.guard("charge", worst_case_cost=8).allowed


def test_settle_by_id_string(tmp_path):
    sa = make(tmp_path, cap=10)
    d = sa.guard("charge", worst_case_cost=6)
    assert sa.settle(d.reservation_id, 1).code == "settled"


def test_no_double_release(tmp_path):
    sa = make(tmp_path, cap=10)
    d = sa.guard("charge", worst_case_cost=6)
    assert sa.settle(d, 3).code == "settled"
    again = sa.settle(d, 3)
    assert not again.allowed and again.code == "already_settled"
    assert sa.release(d).code == "already_settled"
    assert sa.cost_status()["spent"] == Decimal(3)
    e = sa.guard("charge", worst_case_cost=1)
    assert sa.release(e).code == "released"
    assert sa.release(e).code == "already_settled"
    assert sa.settle(e, 1).code == "already_settled"
    st = sa.cost_status()
    assert st["spent"] == Decimal(3) and st["reserved"] == 0


def test_unknown_reservation_changes_nothing(tmp_path):
    sa = make(tmp_path, cap=10)
    assert sa.settle("nope", 1).code == "reservation_unknown"
    refused = sa.guard("charge", worst_case_cost=50)
    assert sa.settle(refused, 1).code == "reservation_unknown"
    assert sa.cost_status()["spent"] == 0


def test_bad_actual_keeps_the_hold(tmp_path):
    sa = make(tmp_path, cap=10)
    d = sa.guard("charge", worst_case_cost=6)
    for bad in (None, -1, float("nan"), "2"):
        s = sa.settle(d, bad)
        assert s.code == "actual_cost_invalid"
    assert sa.cost_status()["reserved"] == Decimal(6)


def test_unsettled_or_crashed_step_keeps_hold_across_restart(tmp_path):
    sa = make(tmp_path, cap=10)
    sa.guard("charge", worst_case_cost=6)  # never settled, as if the step crashed
    restarted = make(tmp_path, cap=10)
    assert restarted.cost_status()["reserved"] == Decimal(6)
    assert restarted.guard("charge", worst_case_cost=5).code == "cost_cap_exceeded"


def test_actual_above_estimate_is_recorded_and_blocks_later_steps(tmp_path):
    sa = make(tmp_path, cap=10)
    d = sa.guard("charge", worst_case_cost=4)
    s = sa.settle(d, 12)
    assert s.code == "settled" and "above the estimate" in s.reason
    ev = [e for e in sa.log.entries() if e.get("event") == "cost_settle"][-1]
    assert ev["cost"]["above_estimate"] is True and ev["cost"]["over_cap"] is True
    assert ev["system_failure"] is True
    later = sa.guard("charge", worst_case_cost=0)
    assert not later.allowed and later.code == "cost_cap_exceeded"
    assert make(tmp_path, cap=10).guard("read_crm", worst_case_cost=0).code == "cost_cap_exceeded"


def test_actual_above_estimate_but_still_under_cap_allows_later(tmp_path):
    sa = make(tmp_path, cap=10)
    d = sa.guard("charge", worst_case_cost=4)
    sa.settle(d, 6)
    assert sa.guard("charge", worst_case_cost=4).allowed


# ---- decorator and ADK callback ----

def test_decorator_requires_worst_case_when_capped(tmp_path):
    sa = make(tmp_path, cap=10)
    calls = []

    @sa.guarded("charge")
    def charge(x):
        calls.append(x)

    with pytest.raises(Stopped) as e:
        charge(1)
    assert e.value.decision.code == "cost_missing" and calls == []


def test_decorator_settles_to_worst_case_or_actual(tmp_path):
    sa = make(tmp_path, cap=10)

    @sa.guarded("charge", worst_case_cost=3)
    def charge(x):
        return x

    @sa.guarded("charge", worst_case_cost=lambda amount: amount, actual_cost=lambda r: r["cost"])
    def charge2(amount):
        return {"cost": 1}

    assert charge(1) == 1
    assert sa.cost_status()["spent"] == Decimal(3)
    charge2(5)
    st = sa.cost_status()
    assert st["spent"] == Decimal(4) and st["reserved"] == 0


def test_decorator_crash_keeps_hold_unless_release_on_error(tmp_path):
    sa = make(tmp_path, cap=10)

    @sa.guarded("charge", worst_case_cost=3)
    def boom():
        raise RuntimeError("crashed mid-step")

    @sa.guarded("charge", worst_case_cost=2, release_on_error=True)
    def never_ran():
        raise ValueError("refused by the tool before acting")

    with pytest.raises(RuntimeError):
        boom()
    assert sa.cost_status()["reserved"] == Decimal(3)
    with pytest.raises(ValueError):
        never_ran()
    assert sa.cost_status()["reserved"] == Decimal(3)


def test_decorator_without_cap_unchanged(tmp_path):
    sa = make(tmp_path)

    @sa.guarded("charge")
    def charge():
        return "ok"

    assert charge() == "ok"


def test_adk_callback_with_cap(tmp_path):
    sa = make(tmp_path, cap=5)

    class Tool:
        name = "charge"

    class Ctx:
        state = {}

    assert sa.adk_before_tool_callback()(Tool(), {})["code"] == "cost_missing"
    cb = sa.adk_before_tool_callback(worst_case_cost={"charge": 3})
    ctx = Ctx()
    assert cb(Tool(), {"cost_cap": 999}, ctx) is None
    rid = ctx.state["stop_authority_reservation_id"]
    assert sa.cost_status()["reserved"] == Decimal(3)
    refused = cb(Tool(), {}, Ctx())
    assert refused["status"] == "refused" and refused["code"] == "cost_cap_exceeded"
    sa.settle(rid, 1)
    assert sa.cost_status()["spent"] == Decimal(1)
    assert sa.adk_before_tool_callback(worst_case_cost=lambda n, a: 2)(Tool(), {}) is None


def test_adk_callback_without_cap_unchanged(tmp_path):
    sa = make(tmp_path)

    class Tool:
        name = "charge"

    assert sa.adk_before_tool_callback()(Tool(), {}) is None


# ---- concurrency ----

def test_threads_cannot_overspend(tmp_path):
    sa = make(tmp_path, cap=10)
    results = []
    barrier = threading.Barrier(20)

    def run():
        barrier.wait()
        results.append(sa.guard("charge", worst_case_cost=1).allowed)

    ts = [threading.Thread(target=run) for _ in range(20)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert sum(results) == 10
    assert sa.cost_status()["reserved"] == Decimal(10)


def _proc_worker(state_dir, n, q):
    sys.path.insert(0, SRC)
    from stop_authority import StopAuthority
    sa = StopAuthority("bot", "Owner", allow=["charge"], state_dir=state_dir, cost_cap=10)
    q.put(sum(sa.guard("charge", worst_case_cost=1).allowed for _ in range(n)))


def test_processes_sharing_state_dir_cannot_overspend(tmp_path):
    make(tmp_path, cap=10)
    ctx = mp.get_context("spawn")
    q = ctx.Queue()
    ps = [ctx.Process(target=_proc_worker, args=(str(tmp_path), 8, q)) for _ in range(4)]
    [p.start() for p in ps]
    got = [q.get(timeout=60) for _ in ps]
    [p.join(60) for p in ps]
    assert sum(got) == 10
    assert make(tmp_path, cap=10).cost_status()["reserved"] == Decimal(10)


def test_hold_survives_process_crash(tmp_path):
    code = (
        "import sys, os; sys.path.insert(0, %r)\n"
        "from stop_authority import StopAuthority\n"
        "sa = StopAuthority('bot', 'Owner', allow=['charge'], state_dir=%r, cost_cap=10)\n"
        "d = sa.guard('charge', worst_case_cost=7)\n"
        "print(d.allowed, flush=True)\n"
        "os._exit(1)  # crash before settling\n"
    ) % (SRC, str(tmp_path))
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
    assert out.stdout.strip() == "True", out.stderr
    sa = make(tmp_path, cap=10)
    assert sa.cost_status()["reserved"] == Decimal(7)
    assert sa.guard("charge", worst_case_cost=4).code == "cost_cap_exceeded"


def test_unlockable_spend_state_fails_closed(tmp_path):
    sa = make(tmp_path, cap=10)
    (tmp_path / "bot.cost.lock").mkdir()  # the lock path cannot be opened as a file
    d = sa.guard("charge", worst_case_cost=1)
    assert not d.allowed and d.code == "cost_state_error" and d.reservation_id is None
    assert decisions(sa)[-1]["system_failure"] is True
    assert sa.settle("abc", 1).code == "cost_state_error"
    assert make(tmp_path).guard("charge").allowed  # no cap: unaffected


# ---- review fixes: log lock, stop during approval, slow approval, killed process ----

def _log_race_worker(state_dir, n):
    sys.path.insert(0, SRC)
    from stop_authority import StopAuthority
    sa = StopAuthority("bot", "Owner", allow=["x"], state_dir=state_dir)
    for i in range(n):
        if i % 5 == 4:
            sa.log.append({"event": "note", "i": i})  # a direct append, as leak checks do
        else:
            sa.guard("x")


def test_processes_writing_the_log_without_a_cap_keep_the_chain(tmp_path):
    make(tmp_path)
    ctx = mp.get_context("spawn")
    ps = [ctx.Process(target=_log_race_worker, args=(str(tmp_path), 25)) for _ in range(4)]
    [p.start() for p in ps]
    [p.join(60) for p in ps]
    sa = make(tmp_path)
    assert len(sa.log.entries()) == 100
    assert verify(sa.log.path) == (True, None, "chain intact")


def test_threads_writing_the_log_keep_the_chain(tmp_path):
    sa = make(tmp_path)
    barrier = threading.Barrier(8)

    def run():
        barrier.wait()
        for _ in range(20):
            sa.guard("read_crm")

    ts = [threading.Thread(target=run) for _ in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert len(sa.log.entries()) == 160
    assert verify(sa.log.path)[0]


def test_kill_lift_and_guard_from_processes_keep_the_chain(tmp_path):
    make(tmp_path)
    code = (
        "import sys; sys.path.insert(0, %r)\n"
        "from stop_authority import StopAuthority\n"
        "sa = StopAuthority('bot', 'Owner', allow=['x'], state_dir=%r)\n"
        "for _ in range(15):\n"
        "    sa.guard('x'); sa.kill('anyone'); sa.lift('Owner')\n"
    ) % (SRC, str(tmp_path))
    ps = [subprocess.Popen([sys.executable, "-c", code]) for _ in range(3)]
    assert all(p.wait(60) == 0 for p in ps)
    sa = make(tmp_path)
    assert len(sa.log.entries()) == 135
    assert verify(sa.log.path)[0]


def test_unlockable_log_means_no_action(tmp_path):
    sa = make(tmp_path)
    sa.log.lock_path.mkdir()  # the log lock path cannot be opened as a file
    d = sa.guard("read_crm")
    assert not d.allowed and d.code == "log_error"
    capped = make(tmp_path, cap=10)
    d = capped.guard("charge", worst_case_cost=5)
    assert not d.allowed and d.code == "log_error" and d.reservation_id is None
    assert capped.cost_status()["reserved"] == 0


def _approver_that_waits(started, go, answer=True):
    def approver(action, payload, session):
        started.set()
        go.wait(20)
        return answer
    return approver


@pytest.mark.parametrize("cap", [None, 10])
def test_stop_pulled_during_approval_is_refused(tmp_path, cap):
    started, go = threading.Event(), threading.Event()
    sa = make(tmp_path, cap=cap, require_approval=["charge"],
              approver=_approver_that_waits(started, go))
    out = []
    t = threading.Thread(target=lambda: out.append(
        sa.guard("charge", worst_case_cost=3) if cap else sa.guard("charge")))
    t.start()
    assert started.wait(10)
    sa.kill("anyone", reason="pulled while approval was pending")
    go.set()
    t.join(10)
    d = out[0]
    assert not d.allowed and d.code == "stopped" and d.reservation_id is None
    assert decisions(sa)[-1]["code"] == "stopped"
    assert "system_failure" not in decisions(sa)[-1]
    if cap:
        assert sa.cost_status()["reserved"] == 0
    assert verify(sa.log.path)[0]


@pytest.mark.parametrize("cap", [None, 10])
def test_stop_pulled_during_approval_from_another_process_is_refused(tmp_path, cap):
    started, go = threading.Event(), threading.Event()
    sa = make(tmp_path, cap=cap, require_approval=["charge"],
              approver=_approver_that_waits(started, go))
    out = []
    t = threading.Thread(target=lambda: out.append(
        sa.guard("charge", worst_case_cost=3) if cap else sa.guard("charge")))
    t.start()
    assert started.wait(10)
    code = ("import sys; sys.path.insert(0, %r)\n"
            "from stop_authority import StopAuthority\n"
            "StopAuthority('bot', 'Owner', state_dir=%r).kill('anyone')\n") % (SRC, str(tmp_path))
    assert subprocess.run([sys.executable, "-c", code], timeout=60).returncode == 0
    go.set()
    t.join(10)
    assert out[0].code == "stopped"
    if cap:
        assert sa.cost_status()["reserved"] == 0


def test_approval_still_allows_when_no_stop_is_pulled(tmp_path):
    sa = make(tmp_path, cap=10, require_approval=["charge"], approver=lambda a, p, s: True)
    d = sa.guard("charge", worst_case_cost=3)
    assert d.allowed and d.reservation_id  # the cost check sets the yes code to allowed
    assert make(tmp_path, require_approval=["charge"], approver=lambda a, p, s: True).guard("charge").allowed


def test_slow_approver_does_not_block_another_step(tmp_path):
    started, go = threading.Event(), threading.Event()
    sa = make(tmp_path, cap=10, require_approval=["charge"],
              approver=_approver_that_waits(started, go))
    out = []
    t = threading.Thread(target=lambda: out.append(sa.guard("charge", worst_case_cost=3)))
    t.start()
    try:
        assert started.wait(10)
        other = make(tmp_path, cap=10)  # another instance, same state_dir
        done = []
        t2 = threading.Thread(target=lambda: done.append(other.guard("read_crm", worst_case_cost=1)))
        t2.start()
        t2.join(5)
        assert not t2.is_alive(), "another step waited on the pending approval"
        assert done[0].allowed and done[0].reservation_id
        assert other.settle(done[0], 1).code == "settled"
    finally:
        go.set()
        t.join(10)
    assert out[0].allowed


def test_hold_survives_a_process_killed_between_hold_and_settle(tmp_path):
    import os
    import signal
    code = (
        "import sys, os, signal, time; sys.path.insert(0, %r)\n"
        "from stop_authority import StopAuthority\n"
        "sa = StopAuthority('bot', 'Owner', allow=['charge'], state_dir=%r, cost_cap=10)\n"
        "d = sa.guard('charge', worst_case_cost=7)\n"
        "print(d.allowed, d.reservation_id, flush=True)\n"
        "time.sleep(60)  # the step is running; never settles\n"
    ) % (SRC, str(tmp_path))
    proc = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True)
    line = proc.stdout.readline().split()
    assert line[0] == "True"
    rid = line[1]
    proc.kill()  # killed, not a clean exit (SIGKILL on POSIX, TerminateProcess on Windows)
    rc = proc.wait(10)
    if os.name == "nt":
        assert rc != 0
    else:
        assert rc == -signal.SIGKILL
    restarted = make(tmp_path, cap=10)
    st = restarted.cost_status()
    assert st["reserved"] == Decimal(7) and rid in st["open_reservations"]
    assert restarted.guard("charge", worst_case_cost=4).code == "cost_cap_exceeded"


def test_settle_and_release_are_in_the_evidence_log(tmp_path):
    sa = make(tmp_path, cap=10)
    a = sa.guard("charge", worst_case_cost=3)
    sa.settle(a, 2)
    b = sa.guard("charge", worst_case_cost=4)
    sa.release(b)
    ev = sa.log.entries()
    s = [e for e in ev if e["event"] == "cost_settle"][-1]
    assert s["cost"]["reservation_id"] == a.reservation_id
    assert s["cost"]["worst_case"] == "3" and s["cost"]["actual"] == "2"
    r = [e for e in ev if e["event"] == "cost_release"][-1]
    assert r["code"] == "released" and r["cost"]["reservation_id"] == b.reservation_id
    assert r["cost"]["worst_case"] == "4" and r["cost"]["actual"] == "0"
    assert "known not to have spent" in r["cost"]["release_reason"]
    assert verify(sa.log.path)[0]


def test_release_on_error_is_logged_as_a_release(tmp_path):
    sa = make(tmp_path, cap=10)

    @sa.guarded("charge", worst_case_cost=2, release_on_error=True)
    def never_ran():
        raise ValueError("refused before acting")

    with pytest.raises(ValueError):
        never_ran()
    assert sa.log.entries()[-1]["event"] == "cost_release"
    assert sa.cost_status()["reserved"] == 0


# ---- second review: async and generator functions, ADK ids, log lock on read-only folders, huge costs ----
import functools
import gc
import inspect
import os
import warnings


async def _af():
    return {"cost": 4}


def _gen():
    yield {"cost": 4}


async def _agen():
    yield {"cost": 4}


class _AsyncCall:
    async def __call__(self):
        return {"cost": 4}


class _GenCall:
    def __call__(self):
        yield {"cost": 4}


@pytest.mark.parametrize("fn", [_af, _gen, _agen, functools.partial(_af), functools.partial(_gen),
                                functools.partial(functools.partial(_agen)), _AsyncCall(), _GenCall(),
                                functools.partial(_AsyncCall())],
                         ids=["async", "generator", "asyncgen", "partial-async", "partial-gen",
                              "partial-partial-asyncgen", "callable-async", "callable-gen", "partial-callable-async"])
@pytest.mark.parametrize("kw", [{"worst_case_cost": 4, "actual_cost": lambda r: 1}, {"worst_case_cost": 4}, {}],
                         ids=["actual", "worst-only", "cap-only"])
def test_guarded_rejects_deferred_functions_when_cost_applies(tmp_path, fn, kw):
    sa = make(tmp_path, cap=10)
    with pytest.raises(TypeError, match="guard\\(\\) before the async work, then settle\\(\\)"):
        sa.guarded("charge", **kw)(fn)
    assert sa.cost_status()["spent"] == 0 and sa.cost_status()["reserved"] == 0


def test_guarded_rejects_deferred_function_with_cost_args_and_no_cap(tmp_path):
    sa = make(tmp_path)
    with pytest.raises(TypeError):
        sa.guarded("charge", worst_case_cost=4)(_af)
    with pytest.raises(TypeError):
        sa.guarded("charge", actual_cost=lambda r: 1)(_gen)


def test_guarded_async_without_cap_or_cost_args_unchanged(tmp_path):
    sa = make(tmp_path)

    @sa.guarded("charge")
    async def charge():
        return "ok"

    @sa.guarded("charge")
    def items():
        yield "ok"

    c = charge()
    assert inspect.iscoroutine(c)
    c.close()
    assert list(items()) == ["ok"]
    assert not cost_file(tmp_path).exists()


def test_blocker_repro_async_no_longer_settles_early(tmp_path):
    sa = make(tmp_path, cap=10)
    with pytest.raises(TypeError):
        sa.guarded("charge", worst_case_cost=4, actual_cost=lambda r: 1)(_af)
    st = sa.cost_status()
    assert st["spent"] == 0 and st["reserved"] == 0


def _sync_returns(kind):
    def f():
        if kind == "coroutine":
            return _af()
        if kind == "generator":
            return _gen()
        return _agen()
    return f


class _Awaitable:
    def __init__(self):
        self.closed = False

    def __await__(self):
        return iter(())

    def close(self):
        self.closed = True


@pytest.mark.parametrize("kind", ["coroutine", "generator", "async generator"])
@pytest.mark.parametrize("actual", [lambda r: 1, None, lambda r: 0], ids=["actual-1", "no-actual", "actual-0"])
def test_returned_deferred_keeps_worst_case_hold_and_raises(tmp_path, kind, actual):
    sa = make(tmp_path, cap=10)
    f = sa.guarded("charge", worst_case_cost=4, actual_cost=actual, release_on_error=True)(_sync_returns(kind))
    with warnings.catch_warnings():
        warnings.simplefilter("error", RuntimeWarning)
        with pytest.raises(TypeError, match="has not run yet"):
            f()
        gc.collect()
    st = sa.cost_status()
    assert st["spent"] == 0 and st["reserved"] == Decimal(4)
    allowed = [sa.guard("charge", worst_case_cost=3).allowed for _ in range(3)]
    assert allowed == [True, True, False]


def test_returned_awaitable_is_closed_and_hold_stays(tmp_path):
    sa = make(tmp_path, cap=10)
    made = []

    def f():
        a = _Awaitable()
        made.append(a)
        return a

    with pytest.raises(TypeError, match="awaitable"):
        sa.guarded("charge", worst_case_cost=4, actual_cost=lambda r: 1)(f)()
    assert made[0].closed
    assert sa.cost_status()["reserved"] == Decimal(4) and sa.cost_status()["spent"] == 0


def test_returned_coroutine_with_cost_args_no_cap_raises(tmp_path):
    sa = make(tmp_path)
    with pytest.raises(TypeError, match="has not run yet"):
        sa.guarded("charge", worst_case_cost=4)(_sync_returns("coroutine"))()


def test_returned_coroutine_without_cap_or_cost_args_unchanged(tmp_path):
    sa = make(tmp_path)
    c = sa.guarded("charge")(_sync_returns("coroutine"))()
    assert inspect.iscoroutine(c)
    c.close()


def test_sync_function_still_settles(tmp_path):
    sa = make(tmp_path, cap=10)
    assert sa.guarded("charge", worst_case_cost=4, actual_cost=lambda r: r["cost"])(lambda: {"cost": 1})() == {"cost": 1}
    assert sa.cost_status()["spent"] == Decimal(1)


class _Tool:
    name = "charge"


class _Ctx:
    def __init__(self, call_id=None):
        self.state = {}
        if call_id is not None:
            self.function_call_id = call_id


def test_adk_parallel_calls_keep_their_own_ids(tmp_path):
    sa = make(tmp_path, cap=10)
    cb = sa.adk_before_tool_callback(worst_case_cost=4)
    shared = {}
    a, b = _Ctx("call-a"), _Ctx("call-b")
    a.state = b.state = shared
    assert cb(_Tool(), {}, a) is None and cb(_Tool(), {}, b) is None
    ids = sa.cost_status()["open_reservations"]
    assert len(ids) == 2
    assert shared["stop_authority_reservation_id:call-a"] != shared["stop_authority_reservation_id:call-b"]
    assert {shared["stop_authority_reservation_id:call-a"], shared["stop_authority_reservation_id:call-b"]} == set(ids)
    assert shared["stop_authority_reservation_id"] == shared["stop_authority_reservation_id:call-b"]


def test_adk_lost_id_only_leaves_hold_open(tmp_path):
    sa = make(tmp_path, cap=10)
    cb = sa.adk_before_tool_callback(worst_case_cost=4)

    class NoState:
        pass

    class BadState:
        @property
        def state(self):
            raise RuntimeError("no state")

    assert cb(_Tool(), {}) is None
    assert cb(_Tool(), {}, NoState()) is None
    refused = cb(_Tool(), {}, BadState())
    assert refused["code"] == "cost_cap_exceeded"  # the two lost ids are still held
    st = sa.cost_status()
    assert st["spent"] == 0 and st["reserved"] == Decimal(8) and len(st["open_reservations"]) == 2


def test_adk_state_that_refuses_writes_keeps_hold(tmp_path):
    sa = make(tmp_path, cap=10)

    class Frozen(dict):
        def __setitem__(self, k, v):
            raise RuntimeError("read only")

    ctx = _Ctx("x")
    ctx.state = Frozen()
    assert sa.adk_before_tool_callback(worst_case_cost=4)(_Tool(), {}, ctx) is None
    assert sa.cost_status()["reserved"] == Decimal(4)


def _readonly_dir_setup(tmp_path, warm_sa, remove_locks):
    warm_sa.guard("read_crm")
    if remove_locks:
        for p in tmp_path.iterdir():
            if p.name.endswith(".lock"):
                p.unlink()


needs_perms = pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="needs POSIX permissions and a non-root user")


@needs_perms
def test_no_cap_readonly_folder_without_log_lock_still_allowed(tmp_path):
    sa = make(tmp_path)
    _readonly_dir_setup(tmp_path, sa, True)
    os.chmod(tmp_path, 0o555)
    try:
        d = sa.guard("read_crm")
        assert d.allowed
        assert not (tmp_path / "bot.log.jsonl.lock").exists()
    finally:
        os.chmod(tmp_path, 0o755)
    assert verify(sa.log.path)[0]


@needs_perms
def test_no_cap_readonly_log_lock_file_still_locks_and_allows(tmp_path):
    sa = make(tmp_path)
    sa.guard("read_crm")
    lock = tmp_path / "bot.log.jsonl.lock"
    os.chmod(lock, 0o444)
    try:
        assert sa.guard("read_crm").allowed
    finally:
        os.chmod(lock, 0o644)
    assert verify(sa.log.path)[0]


@needs_perms
def test_cap_readonly_folder_without_log_lock_still_refused(tmp_path):
    sa = make(tmp_path, cap=10)
    sa.guard("charge", worst_case_cost=1)
    for p in tmp_path.iterdir():
        if p.name.endswith(".lock"):
            p.unlink()
    os.chmod(tmp_path, 0o555)
    try:
        d = sa.guard("charge", worst_case_cost=1)
        assert not d.allowed and d.code == "log_error"
    finally:
        os.chmod(tmp_path, 0o755)


def test_huge_worst_case_is_cost_invalid(tmp_path):
    sa = make(tmp_path, cap=10)
    for w in (Decimal("1E+1000000"), Decimal("1E+999999999")):
        d = sa.guard("charge", worst_case_cost=w)
        assert not d.allowed and d.code == "cost_invalid"
        assert "too large" in d.reason and "lock" not in d.reason
    assert sa.cost_status()["reserved"] == 0
    assert sa.guard("charge", worst_case_cost=1).allowed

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

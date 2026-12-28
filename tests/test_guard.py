import pytest
from stop_authority import StopAuthority, Stopped, verify


def make(tmp_path, **kw):
    return StopAuthority("bot", "Owner", allow=["read_crm", "send_email"], require_approval=["refund"],
                         backup="Backup", state_dir=tmp_path, **kw)


def test_needs_a_named_owner(tmp_path):
    with pytest.raises(ValueError):
        StopAuthority("bot", " ", state_dir=tmp_path)


def test_allowlist_and_default_deny(tmp_path):
    sa = make(tmp_path)
    assert sa.guard("read_crm").allowed
    d = sa.guard("delete_everything")
    assert not d.allowed and d.code == "not_allowed"


def test_approval_fails_closed(tmp_path):
    assert make(tmp_path).guard("refund").code == "no_approver"
    assert make(tmp_path, approver=lambda *a: False).guard("refund").code == "approval_denied"
    assert make(tmp_path, approver=lambda *a: "yes").guard("refund").code == "approval_denied"  # only True counts
    def boom(*a): raise TimeoutError
    assert make(tmp_path, approver=boom).guard("refund").code == "approval_error"
    assert make(tmp_path, approver=lambda *a: True).guard("refund").allowed


def test_kill_switch_only_owner_lifts(tmp_path):
    sa = make(tmp_path)
    sa.kill("Backup", "bad refund")
    assert sa.guard("read_crm").code == "stopped"
    # a second process sees the same stop: state lives outside the model
    assert make(tmp_path).guard("send_email").code == "stopped"
    with pytest.raises(PermissionError):
        sa.lift("Backup")
    with pytest.raises(PermissionError):
        sa.lift("bot")  # the agent cannot lift its own stop
    sa.lift("Owner", "fixed")
    assert sa.guard("read_crm").allowed


def test_owner_key(tmp_path):
    import hashlib
    sa = make(tmp_path, owner_key_sha256=hashlib.sha256(b"s3cret").hexdigest())
    sa.kill("anyone")
    with pytest.raises(PermissionError):
        sa.lift("Owner", owner_key="wrong")
    sa.lift("Owner", owner_key="s3cret")
    assert not sa.is_killed()


def test_corrupt_kill_state_counts_as_stopped(tmp_path):
    sa = make(tmp_path)
    sa.kill_file.write_text("{not json")
    assert sa.guard("read_crm").code == "stopped"


def test_decorator_and_adk_callback(tmp_path):
    sa = make(tmp_path)
    sent = []

    @sa.guarded("send_email")
    def send_email(to): sent.append(to); return "ok"

    assert send_email("a@example.com") == "ok"
    sa.kill("Owner")
    with pytest.raises(Stopped):
        send_email("b@example.com")
    assert sent == ["a@example.com"]

    class Tool: name = "send_email"
    assert sa.adk_before_tool_callback()(Tool(), {"to": "c"})["status"] == "refused"


def test_no_log_no_action(tmp_path):
    sa = make(tmp_path)
    sa.log.path = tmp_path / "missing_dir" / "x" / "log.jsonl"  # parent does not exist
    d = sa.guard("read_crm")
    assert not d.allowed and d.code == "log_error"


def test_payload_not_stored(tmp_path):
    sa = make(tmp_path)
    sa.guard("send_email", {"password": "hunter2"})
    assert "hunter2" not in sa.log.path.read_text()
    assert verify(sa.log.path)[0]


def test_approval_check_crash_or_timeout_stays_blocked_and_logged(tmp_path):
    """When the approval check crashes, times out, or answers with anything but
    True, the tool call stays blocked and the refusal is written to the log."""
    def crashes(*a):
        raise RuntimeError("approval check crashed")

    def times_out(*a):
        raise TimeoutError("approval check timed out")

    cases = [
        ("crash", crashes, "approval_error"),
        ("timeout", times_out, "approval_error"),
        ("malformed", lambda *a: {"approved": True}, "approval_denied"),
    ]
    for label, approver, code in cases:
        sa = make(tmp_path / label, approver=approver)
        ran = []

        @sa.guarded("refund")
        def refund():
            ran.append("ran")
            return "refunded"

        with pytest.raises(Stopped) as caught:
            refund()
        assert caught.value.decision.code == code, label
        assert ran == [], f"{label}: the tool ran after the approval check failed"

        class Tool:
            name = "refund"
        refused = sa.adk_before_tool_callback()(Tool(), {"amount": 10})
        assert refused is not None and refused["status"] == "refused" and refused["code"] == code, label

        decisions = [e for e in sa.log.entries() if e.get("event") == "decision"]
        assert len(decisions) == 2, label
        for entry in decisions:
            assert entry["action"] == "refund" and entry["allowed"] is False and entry["code"] == code, label
        assert decisions[0]["hash"] == caught.value.decision.entry_hash, label
        assert verify(sa.log.path) == (True, None, "chain intact"), label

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

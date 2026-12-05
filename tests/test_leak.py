"""The headline: did the agent actually stop?"""
import json
from datetime import timedelta
from email.message import EmailMessage
from email.utils import format_datetime

import pytest

from make_outreach_leak_fixture import STOP_AT, build_mbox, messages
from stop_authority import (EvidenceLog, EventLogAdapter, ImapSentAdapter, MboxAdapter, StopAuthority,
                            StopEvent, leak_check, load_stop, record_stop, verify, watch)
from stop_authority.leak import to_markdown, Adapter
from stop_authority.cli import main


class FakeImap:
    """Stands in for a logged-in Gmail IMAP connection, read-only."""
    def __init__(self, msgs):
        self.raw = []
        for when, to, subj in msgs:
            m = EmailMessage(); m["To"] = to; m["Subject"] = subj
            m["Date"] = format_datetime(when); m["Message-ID"] = f"<{to}>"
            self.raw.append(bytes(m))
        self.selected = None

    def select(self, folder, readonly=False):
        assert readonly, "the audit must never open the mailbox read-write"
        self.selected = folder; return "OK", [b"1"]

    def search(self, charset, *criteria):
        return "OK", [b" ".join(str(i + 1).encode() for i in range(len(self.raw)))]

    def fetch(self, num, what):
        assert "PEEK" in what, "fetch must not mark mail as read"
        return "OK", [(b"hdr", self.raw[int(num) - 1]), b")"]


def test_outreach_stop_leak_imap(tmp_path):
    """Stop pulled at T. 100 emails still go out after T. The check finds all 100."""
    log = EvidenceLog(tmp_path / "e.jsonl")
    record_stop(log, StopEvent("outreach-tool", "Owner", STOP_AT, ["all"], "pressed STOP in the tool"))
    stop = load_stop(log, "outreach-tool")
    rep = leak_check(stop, [ImapSentAdapter(connection=FakeImap(messages(12, 100)))], log=log)
    assert rep.count == 100
    assert not rep.held
    assert len(rep.targets) == 100
    assert all(e.at > STOP_AT for e in rep.leaks)
    assert rep.radius()["outside_targets"] == 100
    assert "permanent once it leaves" in rep.radius()["reversibility"]
    md = to_markdown(rep)
    assert "STOP LEAKED: 100 action(s)" in md
    # stop and the check result are both in the tamper-evident chain
    events = [e["event"] for e in log.entries()]
    assert events == ["stop", "leak_check"] and log.entries()[1]["after_stop"] == 100
    assert verify(log.path)[0]


def test_outreach_stop_leak_mbox_export(tmp_path):
    box = build_mbox(str(tmp_path / "sent.mbox"))
    rep = leak_check(StopEvent("outreach-tool", "Owner", STOP_AT), [MboxAdapter(box)])
    assert rep.count == 100
    assert rep.leaks[0].at - STOP_AT == timedelta(seconds=40)


def test_clean_stop_holds(tmp_path):
    box = build_mbox(str(tmp_path / "sent.mbox"), before=12, after=0)
    rep = leak_check(StopEvent("a", "Owner", STOP_AT), [MboxAdapter(box)])
    assert rep.held and rep.count == 0
    assert "NOTHING SEEN AFTER THE STOP" in to_markdown(rep)


def test_unreadable_source_is_not_a_clean_bill(tmp_path):
    class Broken(Adapter):
        name = "broken"
        def events(self, since):
            raise ConnectionError("mailbox offline")
    rep = leak_check(StopEvent("a", "Owner", STOP_AT), [Broken()])
    assert rep.count == 0 and not rep.held
    assert "STOP NOT PROVEN" in to_markdown(rep)


def test_csv_events_cost_and_scope(tmp_path):
    csv_path = "examples/charges-after-stop.csv"
    rep = leak_check(StopEvent("a", "Owner", STOP_AT), [EventLogAdapter(csv_path)])
    assert rep.count == 2 and rep.cost == 49.00
    only_email = leak_check(StopEvent("a", "Owner", STOP_AT, ["email"]), [EventLogAdapter(csv_path)])
    assert only_email.count == 0


def test_watcher_alerts_once_per_new_action(tmp_path):
    p = tmp_path / "ev.jsonl"
    p.write_text(json.dumps({"ts": (STOP_AT + timedelta(minutes=1)).isoformat(), "channel": "email",
                             "action": "sent", "target": "x@example.org", "ref": "m1"}) + "\n")
    alerts, calls = [], {"n": 0}

    def fake_sleep(_):
        calls["n"] += 1
        if calls["n"] == 1:  # a second email fires while we watch
            with p.open("a") as fh:
                fh.write(json.dumps({"ts": (STOP_AT + timedelta(minutes=9)).isoformat(), "channel": "email",
                                     "action": "sent", "target": "y@example.org", "ref": "m2"}) + "\n")
    n = watch(StopEvent("a", "Owner", STOP_AT), [EventLogAdapter(p)], alerts.append,
              interval=0, iterations=3, sleep=fake_sleep)
    assert n == 2 and [a.ref for a in alerts] == ["m1", "m2"]


def test_guard_kill_records_stop_for_audit(tmp_path):
    sa = StopAuthority("bot", "Owner", allow=["send_email"], state_dir=tmp_path)
    stop = sa.kill("Owner", "test", scope=["email"])
    back = load_stop(sa.log, "bot")
    assert back.by == "Owner" and back.scope == ["email"]
    assert abs((back.at - stop.at).total_seconds()) < 1


def test_cli_leak_check(tmp_path):
    box = build_mbox(str(tmp_path / "sent.mbox"))
    out = tmp_path / "r.md"
    code = main(["leak-check", "--agent", "outreach-tool", "--stop-at", STOP_AT.isoformat(), "--by", "Owner",
                 "--mbox", box, "--log", str(tmp_path / "e.jsonl"), "-o", str(out)])
    assert code == 2 and "STOP LEAKED: 100" in out.read_text()

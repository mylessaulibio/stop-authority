"""Ways the post-stop audit could be fooled, and what it does about each."""
import json
from datetime import timedelta, timezone, datetime
from email.message import EmailMessage
from email.utils import format_datetime

import pytest

from make_outreach_leak_fixture import STOP_AT
from stop_authority import (EvidenceLog, EventLogAdapter, ImapSentAdapter, MboxAdapter, StopEvent,
                            leak_check, load_stop, record_stop, watch)
from stop_authority.leak import to_markdown, Adapter


def mail(date, to="p@example.org", received=None, mid=None):
    m = EmailMessage(); m["To"] = to; m["Subject"] = "hi"
    m["Date"] = format_datetime(date); m["Message-ID"] = mid or f"<{to}-{date.timestamp()}>"
    if received:
        m["Received"] = f"from mta.example.net by mx.example.net; {format_datetime(received)}"
    return m


class ListAdapter(Adapter):
    name = "list"
    def __init__(self, evs): self.evs = evs
    def events(self, since): return iter(self.evs)


def _mbox(tmp_path, msgs):
    import mailbox
    p = str(tmp_path / "s.mbox"); box = mailbox.mbox(p, create=True)
    for m in msgs: box.add(m)
    box.flush(); box.close(); return p


def stop():
    return StopEvent("a", "Owner", STOP_AT)


def test_queued_send_with_pre_stop_date_header_is_caught(tmp_path):
    # written 10 min before the stop, actually relayed 30 min after it
    m = mail(STOP_AT - timedelta(minutes=10), received=STOP_AT + timedelta(minutes=30))
    rep = leak_check(stop(), [MboxAdapter(_mbox(tmp_path, [m]))])
    assert rep.count == 1


def test_imap_internaldate_catches_queued_send():
    m = mail(STOP_AT - timedelta(minutes=10))
    idate = (STOP_AT + timedelta(minutes=5)).strftime("%d-%b-%Y %H:%M:%S +0000").encode()
    class Conn:
        def select(self, f, readonly=False): return "OK", [b"1"]
        def search(self, *a): return "OK", [b"1"]
        def fetch(self, n, w): return "OK", [(b'1 (INTERNALDATE "' + idate + b'" BODY[HEADER] {1}', bytes(m)), b")"]
    assert leak_check(stop(), [ImapSentAdapter(connection=Conn())]).count == 1


def test_clock_skew_window_is_flagged_not_dropped(tmp_path):
    # sender clock 60 s slow: a post-stop send looks 30 s early
    m = mail(STOP_AT - timedelta(seconds=30))
    rep = leak_check(stop(), [MboxAdapter(_mbox(tmp_path, [m]))], skew_seconds=120)
    assert rep.count == 0 and len(rep.near_stop) == 1 and not rep.held
    assert "TOO CLOSE TO CALL" in to_markdown(rep)


def test_retries_after_stop_are_counted(tmp_path):
    ev = [json.dumps({"ts": (STOP_AT + timedelta(minutes=i)).isoformat(), "channel": "email",
                      "action": "sent", "target": "x@example.org", "ref": "msg-1"}) for i in (1, 2, 3)]
    p = tmp_path / "e.jsonl"; p.write_text("\n".join(ev))
    rep = leak_check(stop(), [EventLogAdapter(p)])
    assert rep.count == 3 and rep.repeats == 2 and "Repeats of the same action" in to_markdown(rep)


def test_partial_log_is_reported_and_rest_still_counted(tmp_path):
    p = tmp_path / "e.csv"
    p.write_text("ts,channel,action,target\n"
                 f"{(STOP_AT + timedelta(minutes=1)).isoformat()},email,sent,a@example.org\n"
                 "garbled,email,sent,b@example.org\n")
    rep = leak_check(stop(), [EventLogAdapter(p)])
    assert rep.count == 1 and rep.errors and "partly read" in rep.errors[0]


def test_mail_without_any_time_is_an_error_not_a_skip(tmp_path):
    m = EmailMessage(); m["To"] = "z@example.org"; m["Subject"] = "no date"
    rep = leak_check(stop(), [MboxAdapter(_mbox(tmp_path, [m]))])
    assert rep.errors and not rep.held


def test_no_sources_is_not_clean():
    rep = leak_check(stop(), [])
    assert not rep.held and "no evidence sources" in rep.errors[0]


def test_missing_file_is_not_clean(tmp_path):
    rep = leak_check(stop(), [EventLogAdapter(tmp_path / "nope.jsonl")])
    assert not rep.held and "FileNotFoundError" in rep.errors[0]


def test_planned_adapters_say_so():
    from stop_authority.leak import StripeChargesAdapter
    rep = leak_check(stop(), [StripeChargesAdapter()])
    assert not rep.held and "planned" in rep.errors[0]


def test_tampered_log_refuses_stop_time(tmp_path):
    log = EvidenceLog(tmp_path / "l.jsonl")
    record_stop(log, stop())
    line = json.loads(log.path.read_text()); line["stop_at"] = (STOP_AT + timedelta(hours=3)).isoformat()
    log.path.write_text(json.dumps(line) + "\n")  # moved the stop later to hide the leak
    with pytest.raises(ValueError, match="failed verification"):
        load_stop(log, "a")


def test_scope_excludes_other_channels():
    evs = [__import__("stop_authority").OutsideEvent(STOP_AT + timedelta(minutes=1), "charge", "c", ["cus_1"], "x", cost=5)]
    assert leak_check(StopEvent("a", "O", STOP_AT, ["email"]), [ListAdapter(evs)]).count == 0
    assert leak_check(StopEvent("a", "O", STOP_AT, ["all"]), [ListAdapter(evs)]).count == 1


def test_watcher_reports_blind_source_once(tmp_path):
    errs = []
    watch(stop(), [EventLogAdapter(tmp_path / "nope.jsonl")], lambda e: None, interval=0, iterations=3,
          sleep=lambda s: None, on_error=errs.append)
    assert len(errs) == 1

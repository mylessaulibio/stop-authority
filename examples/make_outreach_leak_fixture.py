"""Builds a fake Sent folder that reproduces the real case: the stop was
pulled at T, and about 100 outreach emails still went out after it.
All addresses are fictional (example.com / example.org)."""
from __future__ import annotations

import mailbox
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import format_datetime, make_msgid

STOP_AT = datetime(2026, 11, 20, 15, 0, 0, tzinfo=timezone.utc)  # 10:00 AM ET


def messages(before: int = 12, after: int = 100):
    out = []
    for i in range(before):  # normal sends before the stop
        out.append((STOP_AT - timedelta(minutes=5 * (before - i)), f"lead{i:03d}@example.com", "Quick question"))
    for i in range(after):   # the leak: one send roughly every 90 s after the stop
        out.append((STOP_AT + timedelta(seconds=40 + 90 * i), f"prospect{i:03d}@example.org", "Following up on my last note"))
    return out


def build_mbox(path: str, before: int = 12, after: int = 100) -> str:
    box = mailbox.mbox(path, create=True)
    box.lock()
    try:
        for when, to, subj in messages(before, after):
            m = EmailMessage()
            m["From"] = "owner@example.net"
            m["To"] = to
            m["Subject"] = subj
            m["Date"] = format_datetime(when)
            m["Message-ID"] = make_msgid(domain="example.net")
            m.set_content("(body omitted in fixture)")
            box.add(m)
        box.flush()
    finally:
        box.unlock()
        box.close()
    return path


if __name__ == "__main__":
    import sys
    print(build_mbox(sys.argv[1] if len(sys.argv) > 1 else "sent-after-stop.mbox"))

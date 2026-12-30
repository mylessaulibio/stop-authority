"""Command line: stop-authority {leak-check,watch,record-stop,scan,verify-log}"""
from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timezone

from . import blast, leak
from .disclaimer import CLI as NOTE
from .log import EvidenceLog, checkpoint, verify

BRAKE_DRILL = (
    "A private Brake Drill self-check is at "
    "https://killswitch.aihabits.ai/?utm_source=github&utm_medium=pip&utm_campaign=stop-authority"
)


def _next_enabled(a) -> bool:
    if getattr(a, "no_next", False):
        return False
    v = os.environ.get("STOP_AUTHORITY_NO_NEXT", "").strip().lower()
    return v not in {"1", "true", "yes", "on"}


def _print_next(rep, a) -> None:
    if _next_enabled(a) and rep.count:
        sys.stdout.flush()
        print(BRAKE_DRILL, file=sys.stderr)


def _adapters(a) -> list:
    out = []
    for p in a.mbox or []:
        out.append(leak.MboxAdapter(p))
    for p in a.events or []:
        out.append(leak.EventLogAdapter(p))
    if a.imap_user:
        pw = os.environ.get(a.imap_password_env or "", "")
        if not pw:
            sys.exit(f"set the app password in ${a.imap_password_env} (never on the command line)")
        out.append(leak.ImapSentAdapter(a.imap_host, a.imap_user, pw, a.imap_folder))
    if not out:
        sys.exit("give at least one evidence source: --mbox, --events or --imap-user")
    return out


def _stop(a) -> leak.StopEvent:
    if a.stop_at:
        return leak.StopEvent(a.agent, a.by or "unknown", leak.parse_ts(a.stop_at), a.scope.split(","))
    return leak.load_stop(EvidenceLog(a.log), a.agent)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="stop-authority")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def evidence_args(p):
        p.add_argument("--agent", required=True)
        p.add_argument("--log", default=".stop_authority/evidence.log.jsonl")
        p.add_argument("--stop-at", help="ISO time of the stop; default: last stop recorded in --log")
        p.add_argument("--by", help="who pulled the stop (with --stop-at)")
        p.add_argument("--scope", default="all", help="comma list of channels, default all")
        p.add_argument("--mbox", action="append")
        p.add_argument("--events", action="append", help="JSON, JSONL or CSV event log")
        p.add_argument("--imap-user"); p.add_argument("--imap-host", default="imap.gmail.com")
        p.add_argument("--imap-folder", default='"[Gmail]/Sent Mail"')
        p.add_argument("--imap-password-env", default="STOP_AUTHORITY_IMAP_PASSWORD")
        p.add_argument("--grace", type=float, default=0, help="seconds after the stop to ignore")
        p.add_argument("--skew", type=float, default=120, help="seconds before the stop flagged as too close to call")

    p = sub.add_parser("record-stop", help="write a stop (who, when, scope) to the chained log")
    p.add_argument("--agent", required=True); p.add_argument("--by", required=True)
    p.add_argument("--at", help="ISO time, default now"); p.add_argument("--scope", default="all")
    p.add_argument("--reason", default=""); p.add_argument("--log", default=".stop_authority/evidence.log.jsonl")

    p = sub.add_parser("leak-check", help="list everything that happened after the stop")
    evidence_args(p)
    p.add_argument("--format", choices=["md", "json"], default="md"); p.add_argument("-o", "--out")
    p.add_argument("--tz", default="America/New_York")
    p.add_argument("--no-next", action="store_true",
                   help="do not print the Brake Drill self-check line")

    p = sub.add_parser("watch", help="alert on anything that fires after the stop")
    evidence_args(p); p.add_argument("--interval", type=float, default=60)
    p.add_argument("--iterations", type=int)

    p = sub.add_parser("scan", help="blast radius scan of an MCP config or tool specs")
    p.add_argument("config"); p.add_argument("--owner")
    p.add_argument("--format", choices=["md", "json"], default="md"); p.add_argument("-o", "--out")

    p = sub.add_parser("verify-log", help="check the hash chain")
    p.add_argument("path")
    p.add_argument("--checkpoint", action="store_true",
                   help="print the entry count and head hash, to save outside the log")
    p.add_argument("--expect-entries", type=int, help="entry count saved earlier")
    p.add_argument("--expect-head", help="head hash saved earlier")

    a = ap.parse_args(argv)
    if a.cmd == "watch" and a.iterations is not None and a.iterations < 1:
        sub.choices["watch"].error("--iterations must be 1 or more; with 0 no source is read")
    if a.cmd == "verify-log":
        if a.expect_entries is not None and a.expect_entries < 0:
            sub.choices["verify-log"].error("--expect-entries must be 0 or more")
        if (a.expect_entries is None) != (a.expect_head is None):
            sub.choices["verify-log"].error("pass --expect-entries and --expect-head together, both from the saved checkpoint")
    if a.cmd in ("leak-check", "watch", "scan"):
        print(NOTE, file=sys.stderr)
    if a.cmd == "record-stop":
        at = leak.parse_ts(a.at) if a.at else datetime.now(timezone.utc)
        e = leak.record_stop(EvidenceLog(a.log), leak.StopEvent(a.agent, a.by, at, a.scope.split(","), a.reason))
        print(f"stop recorded at {e['stop_at']} (entry {e['hash'][:12]})")
        return 0
    if a.cmd == "leak-check":
        log = EvidenceLog(a.log)
        try:
            stop = _stop(a)
        except (ValueError, LookupError, OSError) as exc:
            print(f"STOP NOT PROVEN: {exc}", file=sys.stderr)
            return 2
        rep = leak.leak_check(stop, _adapters(a), log=log, grace_seconds=a.grace, skew_seconds=a.skew)
        text = leak.to_markdown(rep, a.tz) if a.format == "md" else leak.to_json(rep)
        if a.out:
            with open(a.out, "w", encoding="utf-8") as fh:
                fh.write(text)
            print(f"wrote {a.out}: {rep.count} action(s) after the stop")
        else:
            print(text)
        for note in getattr(rep.stop, "notes", []):
            print(f"WARNING {note}", file=sys.stderr)
        _print_next(rep, a)
        return 0 if rep.held else 2
    if a.cmd == "watch":
        alert = lambda e: print(f"ALERT {e.at.isoformat()} {e.channel} {e.action} -> {', '.join(e.targets)}", flush=True)
        unread = []

        def warn(m):
            unread.append(m)
            print(f"WARNING source not fully read: {m}", file=sys.stderr, flush=True)

        alerts = []

        def on_alert(e):
            alerts.append(e)
            alert(e)

        try:
            try:
                stop = _stop(a)
            except (ValueError, LookupError, OSError) as exc:
                print(f"STOP NOT PROVEN: {exc}", file=sys.stderr)
                return 2
            for note in getattr(stop, "notes", []):
                print(f"WARNING {note}", file=sys.stderr)
            n = leak.watch(stop, _adapters(a), on_alert, a.interval, a.iterations, log=EvidenceLog(a.log), on_error=warn)
        except KeyboardInterrupt:
            # Ctrl-C ends watch without a traceback. Exit 2 if an alert fired or
            # a source could not be fully read before the interrupt, else 0.
            print("watch stopped by Ctrl-C", file=sys.stderr, flush=True)
            return 2 if alerts or unread else 0
        # Exit codes: 2 if anything fired after the stop (a real leak comes
        # first), else 2 if a source could not be fully read, else 0.
        if n:
            return 2
        return 2 if unread else 0
    if a.cmd == "scan":
        r = blast.load_and_scan(a.config, a.owner)
        text = blast.to_markdown(r) if a.format == "md" else blast.to_json(r)
        if a.out:
            with open(a.out, "w", encoding="utf-8") as fh:
                fh.write(text)
            print(f"wrote {a.out}: score {r.score}/100")
        else:
            print(text)
        return 0
    if a.cmd == "verify-log":
        ok, line, msg = verify(a.path, expect_entries=a.expect_entries, expect_head=a.expect_head)
        print(msg)
        if ok and a.checkpoint:
            count, head = checkpoint(a.path)
            print(f"entries: {count}")
            print(f"head: {head}")
        return 0 if ok else 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

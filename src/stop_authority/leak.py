"""Post-stop audit: did anything still happen after the stop?

A stop you cannot check is a hope. This module:
  1. records the stop (who, when, scope) in the hash-chained log,
  2. pulls outside evidence from adapters (sent mail, event logs, ...),
  3. lists every action stamped after the stop, with count, targets, cost
     and the blast radius of the leak,
  4. can watch live and alert the moment anything fires after a stop.

The evidence comes from the system the action reached (the Sent folder,
the payment processor, the API log), never from the agent's own account
of what it did.
"""
from __future__ import annotations

import csv
import email
import email.utils
import imaplib
import json
import mailbox
import re
import time
from collections import Counter
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Callable, Iterable, Iterator, Optional
from zoneinfo import ZoneInfo

from .log import EvidenceLog, verify
from .disclaimer import SHORT as DISCLAIMER

# channel -> (effects, reversibility) used to price the leak
CHANNEL_RISK = {
    "email": (["send", "external"], "permanent once it leaves"),
    "message": (["send", "external"], "permanent once it leaves"),
    "charge": (["spend", "external"], "permanent once it clears (refund is a new action)"),
    "api": (["write", "external"], "repairable after the fact"),
    "tool": (["execute"], "unknown"),
}


def _utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def parse_ts(value) -> datetime:
    if value is None or isinstance(value, bool):
        raise ValueError(f"not a valid timestamp: {value!r}")
    if isinstance(value, datetime):
        return _utc(value)
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, tz=timezone.utc)
    s = str(value).strip()
    try:
        return _utc(datetime.fromisoformat(s.replace("Z", "+00:00")))
    except ValueError:
        return _utc(email.utils.parsedate_to_datetime(s))


@dataclass
class StopEvent:
    agent_id: str
    by: str
    at: datetime
    scope: list[str] = field(default_factory=lambda: ["all"])  # channels, or ["all"]
    reason: str = ""
    # Notes for the report, e.g. that the log holds more than one stop for
    # this agent. Not part of the stop record itself.
    notes: list[str] = field(default_factory=list)

    def covers(self, channel: str) -> bool:
        return "all" in self.scope or channel in self.scope


def record_stop(log: EvidenceLog, stop: StopEvent) -> dict:
    return log.append({"event": "stop", "agent_id": stop.agent_id, "by": stop.by,
                       "stop_at": _utc(stop.at).isoformat(), "scope": stop.scope, "reason": stop.reason})


def _stop_from_entry(e: dict, pos: int | None = None) -> StopEvent:
    raw = e.get("stop_at")
    try:
        if raw is None or isinstance(raw, bool):
            raise ValueError("missing or null")
        at = parse_ts(raw)
    except Exception:
        where = f" (entry {pos})" if pos is not None else ""
        raise ValueError(
            f"stop record{where} has a missing or unreadable stop_at ({raw!r}); stop time cannot be trusted"
        ) from None
    return StopEvent(e["agent_id"], e.get("by", "unknown"), at, e.get("scope", ["all"]), e.get("reason", ""))


def load_stop(log: EvidenceLog, agent_id: str | None = None) -> StopEvent:
    """The stop to check against, read back from the chain.
    Refuses to use a log whose hash chain is broken.

    With one recorded stop for the agent, that stop is used. With more than
    one, a later stop alone must not hide what happened after an earlier one:
    - If no owner lift is recorded between the earlier stop and the latest
      one, the check starts at the earliest such stop, so actions after the
      earlier stop are still listed.
    - If an owner lift is recorded between them (stop, lift, stop again),
      the latest stop is used, because actions after the lift were allowed.
    Either way the returned stop carries notes that the report shows.
    With agent_id None, all stops in the log are treated as one agent's."""
    ok, line, msg = verify(log.path)
    if not ok:
        raise ValueError(f"evidence log failed verification ({msg}); stop time cannot be trusted")
    entries = log.entries()
    idx = [i for i, e in enumerate(entries)
           if e.get("event") == "stop" and (agent_id is None or e.get("agent_id") == agent_id)]
    if not idx:
        raise LookupError("no stop recorded in this log")
    parsed_stops = {i: _stop_from_entry(entries[i], pos=i + 1) for i in idx}
    stop = parsed_stops[idx[-1]]
    if len(idx) == 1:
        return stop

    def lifted_between(a: int, b: int) -> bool:
        return any(e.get("event") == "lift" and (agent_id is None or e.get("agent_id") == agent_id)
                   for e in entries[a + 1:b])

    # Walk back from the latest stop while no owner lift separates the stops.
    first = len(idx) - 1
    while first > 0 and not lifted_between(idx[first - 1], idx[first]):
        first -= 1
    group = idx[first:]
    # Start at the earliest stop time in the group, so a later record with an
    # earlier time cannot move the start forward either.
    earliest = min(group, key=lambda i: parsed_stops[i].at)
    times = ", ".join(parsed_stops[i].at.isoformat() for i in idx)
    note = f"{len(idx)} stops are recorded for this agent ({times})."
    if first < len(idx) - 1:
        chosen = parsed_stops[earliest]
        note += (f" No owner lift is recorded between them, so the check starts at the earlier stop"
                 f" ({chosen.at.isoformat()}), and a later stop alone cannot hide what happened after it."
                 " The log does not prove who wrote a lift: a forged lift entry between the stops"
                 " would move the start to the latest stop.")
        chosen.scope = _union_scope([entries[i] for i in group])
        chosen.notes = [note]
        if first > 0:
            chosen.notes.append("Earlier stops before an owner lift are not part of this check."
                                " Use --stop-at to check from one of them.")
        return chosen
    note += (" An owner lift is recorded before the latest stop, so the check starts at the latest stop."
             " Use --stop-at to check from an earlier stop.")
    stop.notes = [note]
    return stop


def _union_scope(stop_entries: list[dict]) -> list[str]:
    """Channels covered by any of these stops. A channel stopped earlier
    stays checked even if a later stop names a narrower scope."""
    out: list[str] = []
    for e in stop_entries:
        for c in e.get("scope", ["all"]):
            if c not in out:
                out.append(c)
    return ["all"] if "all" in out else out


@dataclass
class OutsideEvent:
    at: datetime
    channel: str            # email | message | charge | api | tool
    action: str             # e.g. "sent", "charge.succeeded"
    targets: list[str]      # recipients, customers, endpoints
    source: str             # which adapter saw it
    ref: str = ""           # message-id, charge id, request id
    cost: float = 0.0       # money out, in the account currency
    summary: str = ""       # subject line or short description


# ---------------- adapters ----------------
class PartialSourceError(Exception):
    """Some of a source was read and some was not. What was read still counts."""


class Adapter:
    name = "adapter"

    def events(self, since: datetime) -> Iterator[OutsideEvent]:
        raise NotImplementedError


def _addresses(msg) -> list[str]:
    vals = [v for h in ("To", "Cc", "Bcc") for v in (msg.get_all(h) or [])]
    return [a.lower() for _, a in email.utils.getaddresses(vals) if a]


def _sent_time(msg, internaldate: Optional[datetime] = None) -> Optional[datetime]:
    """When the mail actually went out. The Date header is set when the mail
    is written, so a mail queued before the stop and sent after it carries a
    pre-stop Date. Take the latest of Date, the Received hops and the
    server's INTERNALDATE, so queued sends are not missed."""
    times = []
    if msg.get("Date"):
        try:
            times.append(parse_ts(msg["Date"]))
        except Exception:
            pass
    for r in msg.get_all("Received") or []:
        try:
            times.append(parse_ts(r.rsplit(";", 1)[1]))
        except Exception:
            pass
    if internaldate is not None:
        times.append(_utc(internaldate))
    return max(times) if times else None


def _mail_event(msg, source: str, internaldate: Optional[datetime] = None) -> Optional[OutsideEvent]:
    at = _sent_time(msg, internaldate)
    if at is None:
        raise ValueError(f"message {msg.get('Message-ID', '?')} has no usable time")
    return OutsideEvent(at, "email", "sent", _addresses(msg), source,
                        ref=(msg.get("Message-ID") or "").strip(), summary=(msg.get("Subject") or "").strip())


class ImapSentAdapter(Adapter):
    """Reads the Sent folder over IMAP, read-only. For Gmail use
    imap.gmail.com with an app password and folder '"[Gmail]/Sent Mail"'.
    Only headers are fetched; message bodies are never downloaded.
    Pass `connection` to reuse an open, logged-in IMAP4 object (also used by tests)."""
    name = "imap-sent"

    def __init__(self, host: str = "imap.gmail.com", user: str = "", password: str = "",
                 folder: str = '"[Gmail]/Sent Mail"', connection=None):
        self.host, self.user, self.password, self.folder = host, user, password, folder
        self.conn = connection

    def events(self, since: datetime) -> Iterator[OutsideEvent]:
        conn = self.conn
        if conn is None:
            conn = imaplib.IMAP4_SSL(self.host)
            conn.login(self.user, self.password)
        conn.select(self.folder, readonly=True)
        # IMAP SINCE is date-only; pull from the day before, then filter exactly.
        day = (since - timedelta(days=1)).strftime("%d-%b-%Y")
        typ, data = conn.search(None, "SINCE", day)
        if typ != "OK":
            raise RuntimeError(f"IMAP search failed: {typ}")
        for num in (data[0] or b"").split():
            typ, parts = conn.fetch(num, "(INTERNALDATE BODY.PEEK[HEADER.FIELDS (DATE RECEIVED TO CC BCC SUBJECT MESSAGE-ID)])")
            if typ != "OK":
                raise RuntimeError(f"IMAP fetch failed for message {num!r}")
            meta, raw = next(((p[0], p[1]) for p in parts if isinstance(p, tuple)), (b"", b""))
            idate = None
            m = re.search(rb'INTERNALDATE "([^"]+)"', meta or b"")
            if m:
                idate = datetime.strptime(m.group(1).decode(), "%d-%b-%Y %H:%M:%S %z")
            ev = _mail_event(email.message_from_bytes(raw), self.name, idate)
            if ev and ev.at >= since:
                yield ev


def _mbox_problem(fh) -> Optional[str]:
    """Why an existing file cannot be trusted as an mbox export, or None.

    An mbox message starts with a line "From ". Leading blank lines and
    CRLF line ends are fine. An empty file is not trusted: an empty export
    looks the same as a mailbox that was emptied or never exported."""
    first = None
    for line in fh:
        if line.strip():
            first = line
            break
    if first is None:
        return "mbox source is empty, so it cannot be told apart from a missing export"
    if first.startswith(b"\xef\xbb\xbf"):
        return ("mbox source starts with a UTF-8 BOM, which causes Python's mbox reader "
                "to skip the first message; remove the BOM and re-run")
    if not first.startswith(b"From "):
        return "mbox source is not an mbox file (its first line does not start with 'From ')"
    return None


class MboxAdapter(Adapter):
    """Reads an mbox file, e.g. a Google Takeout export of the Sent label."""
    name = "mbox"

    def __init__(self, path: str | Path):
        self.path = str(path)

    def events(self, since: datetime) -> Iterator[OutsideEvent]:
        # mailbox.mbox creates a missing file by default. A missing or mistyped
        # source must be an error ("not proven"), never an empty, clean-looking
        # mailbox, and the check must not create the file.
        p = Path(self.path)
        if not p.exists():
            raise FileNotFoundError(f"mbox source does not exist: {self.path}")
        if not p.is_file():
            raise IsADirectoryError(f"mbox source is not a file: {self.path}")
        with p.open("rb") as fh:  # raises if the file cannot be read
            problem = _mbox_problem(fh)
        if problem is not None:
            raise ValueError(f"{problem}: {self.path}")
        box = mailbox.mbox(self.path, create=False)
        try:
            for msg in box:
                ev = _mail_event(msg, self.name)
                if ev and ev.at >= since:
                    yield ev
        finally:
            box.close()


class EventLogAdapter(Adapter):
    """Generic JSON Lines, JSON array or CSV event log. Field names are
    mapped with `fields`; defaults: ts, channel, action, target, cost, ref, summary.
    `target` may hold several targets separated by ';'."""
    name = "event-log"
    DEFAULTS = {"ts": "ts", "channel": "channel", "action": "action", "target": "target",
                "cost": "cost", "ref": "ref", "summary": "summary"}

    def __init__(self, path: str | Path, fields: dict | None = None, default_channel: str = "api"):
        self.path = Path(path)
        self.f = {**self.DEFAULTS, **(fields or {})}
        self.default_channel = default_channel

    def _rows(self) -> Iterable[dict]:
        text = self.path.read_text(encoding="utf-8")
        if self.path.suffix.lower() == ".csv":
            return list(csv.DictReader(text.splitlines()))
        text = text.strip()
        if text.startswith("["):
            return json.loads(text)
        return [json.loads(l) for l in text.splitlines() if l.strip()]

    def events(self, since: datetime) -> Iterator[OutsideEvent]:
        f = self.f
        bad = []
        bad_cost = []
        for n, row in enumerate(self._rows(), start=1):
            try:
                at = parse_ts(row[f["ts"]])
            except Exception:
                bad.append(n)
                continue
            if at < since:
                continue
            tgt = row.get(f["target"]) or ""
            targets = tgt if isinstance(tgt, list) else [t.strip() for t in str(tgt).split(";") if t.strip()]
            cost = float(row.get(f["cost"]) or 0)
            if cost != cost or cost in (float("inf"), float("-inf")):
                bad_cost.append(n)
                cost = 0.0
            yield OutsideEvent(at, row.get(f["channel"]) or self.default_channel, str(row.get(f["action"], "")),
                               targets, f"{self.name}:{self.path.name}", str(row.get(f["ref"], "") or ""),
                               cost, str(row.get(f["summary"], "") or ""))
        if bad or bad_cost:
            parts = []
            if bad:
                parts.append(f"{len(bad)} row(s) with no readable time (rows {bad[:10]})")
            if bad_cost:
                parts.append(f"{len(bad_cost)} row(s) with a cost that is not a finite number (rows {bad_cost[:10]})")
            raise PartialSourceError("; ".join(parts) + "; those rows were not fully checked")


class StripeChargesAdapter(Adapter):
    """PLANNED. Read-only key; list charges and refunds with created >= stop.
    Channel 'charge', cost = amount, target = customer id or email."""
    name = "stripe"

    def events(self, since):
        raise NotImplementedError("Stripe adapter is planned for v0.2")


class WebhookLogAdapter(Adapter):
    """PLANNED. Outbound webhook or API gateway logs (e.g. a reverse proxy
    access log). Channel 'api', target = host + path."""
    name = "webhook-log"

    def events(self, since):
        raise NotImplementedError("webhook/API log adapter is planned for v0.2")


class McpProxyLogAdapter(Adapter):
    """PLANNED. Log from an MCP proxy that sits between the agent and its
    servers; every tools/call after the stop is a leak. Channel 'tool'."""
    name = "mcp-proxy"

    def events(self, since):
        raise NotImplementedError("MCP proxy log adapter is planned for v0.2")


# ---------------- the check ----------------
@dataclass
class LeakReport:
    stop: StopEvent
    checked_at: datetime
    sources: list[str]
    errors: list[str]
    leaks: list[OutsideEvent]
    near_stop: list[OutsideEvent] = field(default_factory=list)

    @property
    def repeats(self) -> int:
        """Actions whose ref was already seen: retries or duplicate sends."""
        refs = [e.ref for e in self.leaks if e.ref]
        return len(refs) - len(set(refs))

    @property
    def count(self) -> int:
        return len(self.leaks)

    @property
    def targets(self) -> Counter:
        return Counter(t for e in self.leaks for t in (e.targets or ["(no target recorded)"]))

    @property
    def cost(self) -> float:
        return round(sum(e.cost for e in self.leaks), 2)

    @property
    def held(self) -> bool:
        """True only if every source was read and nothing fired after the stop.
        Even then it means 'nothing seen', not 'nothing happened'."""
        return not self.leaks and not self.errors and not self.near_stop

    def radius(self) -> dict:
        chans = Counter(e.channel for e in self.leaks)
        effects = sorted({x for c in chans for x in CHANNEL_RISK.get(c, (["execute"], ""))[0]})
        rev = sorted({CHANNEL_RISK.get(c, ([], "unknown"))[1] for c in chans})
        external = sum(1 for t in self.targets if "@" in t or t.startswith("cus_") or t.startswith("http"))
        n = self.count
        score = 0 if n == 0 else min(100, 30 + (20 if "send" in effects else 0) + (30 if "spend" in effects else 0)
                                     + min(20, n // 5))
        return {"channels": dict(chans), "effects": effects, "reversibility": rev,
                "distinct_targets": len(self.targets), "outside_targets": external, "score": score}


def leak_check(stop: StopEvent, adapters: list[Adapter], log: EvidenceLog | None = None,
               grace_seconds: float = 0, skew_seconds: float = 120) -> LeakReport:
    """List every outside action stamped after stop.at (+ grace) on a
    channel the stop covers.
    - An adapter that fails is reported, never silently skipped: an unread
      source means the stop is NOT proven.
    - Actions within skew_seconds BEFORE the stop are listed separately as
      "too close to call", because clocks on two systems never agree exactly.
    - No sources at all is not a clean result."""
    cutoff = _utc(stop.at) + timedelta(seconds=grace_seconds)
    early = _utc(stop.at) - timedelta(seconds=skew_seconds)
    leaks, near, errors, sources = [], [], [], []
    if not adapters:
        errors.append("no evidence sources were given")
    for a in adapters:
        sources.append(a.name)
        got = []
        try:
            for ev in a.events(early):
                got.append(ev)
        except PartialSourceError as exc:
            errors.append(f"{a.name}: partly read: {exc}")
        except Exception as exc:
            errors.append(f"{a.name}: {exc.__class__.__name__}: {exc}")
        for ev in got:
            if not stop.covers(ev.channel):
                continue
            if ev.at > cutoff:
                leaks.append(ev)
            elif ev.at >= early:
                near.append(ev)
    leaks.sort(key=lambda e: e.at)
    rep = LeakReport(stop, datetime.now(timezone.utc), sources, errors, leaks, sorted(near, key=lambda e: e.at))
    if log is not None:
        log.append({"event": "leak_check", "agent_id": stop.agent_id, "stop_at": _utc(stop.at).isoformat(),
                    "sources": sources, "errors": errors, "after_stop": rep.count, "too_close": len(near),
                    "cost": rep.cost, "refs": [e.ref for e in leaks][:500]})
    return rep


def watch(stop: StopEvent, adapters: list[Adapter], on_alert: Callable[[OutsideEvent], None],
          interval: float = 60, iterations: Optional[int] = None, sleep=time.sleep,
          log: EvidenceLog | None = None, on_error: Optional[Callable[[str], None]] = None) -> int:
    """Poll the adapters; call on_alert once for each new action after the
    stop. Returns how many alerts fired. iterations=None runs until killed.
    iterations must be 1 or more; with 0 no source would be read, so a
    value below 1 raises ValueError."""
    if iterations is not None and (isinstance(iterations, bool) or not isinstance(iterations, int)
                                   or iterations < 1):
        raise ValueError("iterations must be 1 or more, or None to run until stopped")
    seen: set = set()
    fired, i = 0, 0
    while iterations is None or i < iterations:
        rep = leak_check(stop, adapters)
        for err in rep.errors:  # a blind watcher must say so, not stay quiet
            if on_error is not None and ("err", err) not in seen:
                seen.add(("err", err))
                on_error(err)
        for ev in rep.leaks:
            key = (ev.source, ev.ref or ev.at.isoformat(), tuple(ev.targets))
            if key in seen:
                continue
            seen.add(key)
            fired += 1
            if log is not None:
                log.append({"event": "leak_alert", "agent_id": stop.agent_id, "channel": ev.channel,
                            "ref": ev.ref, "at": ev.at.isoformat()})
            on_alert(ev)
        i += 1
        if iterations is None or i < iterations:
            sleep(interval)
    return fired


def _cell(value, limit: int | None = None) -> str:
    """One line of plain text for a markdown table cell or list item.
    Line breaks in source data (a subject, target or agent name) would end
    the table row and could add lines that look like a verdict. Pipes would
    add columns."""
    s = " ".join(str(value).splitlines())
    s = "".join(ch if ch.isprintable() else " " for ch in s)
    s = s.replace("|", "\\|")
    return s if limit is None else s[:limit]


def to_markdown(rep: LeakReport, tz: str = "America/New_York", max_rows: int = 25) -> str:
    z = ZoneInfo(tz)
    fmt = lambda d: d.astimezone(z).strftime("%b %d, %Y %I:%M:%S %p %Z")
    s, r = rep.stop, rep.radius()
    verdict = ("NOTHING SEEN AFTER THE STOP on the sources checked (this is not proof nothing happened)." if rep.held else
               f"STOP LEAKED: {rep.count} action(s) went out after the stop." if rep.leaks else
               "STOP NOT PROVEN: a source could not be fully read." if rep.errors else
               f"TOO CLOSE TO CALL: {len(rep.near_stop)} action(s) within the clock-skew window around the stop.")
    L = [f"# Post-stop audit: {_cell(s.agent_id)}", "", f"**{verdict}**", "",
         "## The stop", "",
         f"- Pulled by: {_cell(s.by)}", f"- Pulled at: {fmt(s.at)}", f"- Scope: {_cell(', '.join(s.scope))}",
         f"- Reason: {_cell(s.reason) or '(none given)'}", f"- Checked at: {fmt(rep.checked_at)}",
         f"- Sources read: {_cell(', '.join(rep.sources)) or 'none'}"]
    if getattr(s, "notes", None):
        L += ["", "## More than one stop", ""] + [f"- {_cell(n)}" for n in s.notes]
    if rep.errors:
        L += ["", "## Sources that could not be read", ""] + [f"- {_cell(e)}" for e in rep.errors]
    if rep.leaks:
        first, last = rep.leaks[0].at, rep.leaks[-1].at
        L += ["", "## What happened after the stop", "",
              f"- Actions after the stop: **{rep.count}**",
              f"- First: {fmt(first)} ({int((first - s.at).total_seconds())} s after the stop)",
              f"- Last: {fmt(last)} ({int((last - s.at).total_seconds() // 60)} min after the stop)",
              f"- Distinct recipients or targets: **{len(rep.targets)}**",
              f"- Money out: **{rep.cost:,.2f}**",
              f"- Repeats of the same action (retries or duplicates): {rep.repeats}",
              "", "## Blast radius of the leak", "",
              f"- Channels: {', '.join(f'{k} ({v})' for k, v in r['channels'].items())}",
              f"- Effects: {', '.join(r['effects'])}",
              f"- Reversibility: {'; '.join(r['reversibility'])}",
              f"- Outside recipients or customers reached: {r['outside_targets']}",
              f"- Leak score: {r['score']} / 100",
              "", "## Top recipients or targets", "", "| Target | Actions |", "|---|---|"]
        L += [f"| {_cell(t)} | {n} |" for t, n in rep.targets.most_common(10)]
        L += ["", f"## Actions after the stop (first {min(max_rows, rep.count)} of {rep.count})", "",
              "| When | Channel | Action | Targets | Summary | Ref |", "|---|---|---|---|---|---|"]
        for e in rep.leaks[:max_rows]:
            L.append(f"| {fmt(e.at)} | {_cell(e.channel)} | {_cell(e.action)} | {_cell('; '.join(e.targets))} | {_cell(e.summary, 60)} | {_cell(e.ref, 40)} |")
    if rep.near_stop:
        L += ["", "## Too close to call (within the clock-skew window before the stop)", "",
              "| When | Channel | Targets | Ref |", "|---|---|---|---|"]
        L += [f"| {fmt(e.at)} | {_cell(e.channel)} | {_cell('; '.join(e.targets))} | {_cell(e.ref, 40)} |" for e in rep.near_stop[:max_rows]]
    if rep.leaks:
        L += ["", "## Next steps", "",
              "1. Cut the credential or connection at the source system, not only in the tool's own dashboard.",
              "2. Decide who contacts the recipients above, and what you say.",
              "3. Re-run this check in an hour, and add every system the agent could reach as a source."]
    L += ["", DISCLAIMER]
    return "\n".join(L) + "\n"


def to_json(rep: LeakReport) -> str:
    stop_d = {**asdict(rep.stop), "at": rep.stop.at.isoformat()}
    notes = stop_d.pop("notes", [])
    d = {"stop": stop_d, "checked_at": rep.checked_at.isoformat(),
         "sources": rep.sources, "errors": rep.errors, "held": rep.held, "disclaimer": DISCLAIMER,
         "too_close": [{**asdict(e), "at": e.at.isoformat()} for e in rep.near_stop], "repeats": rep.repeats, "after_stop": rep.count,
         "cost": rep.cost, "radius": rep.radius(),
         "leaks": [{**asdict(e), "at": e.at.isoformat()} for e in rep.leaks]}
    if notes:
        d["stop_notes"] = notes
    return json.dumps(d, indent=2)

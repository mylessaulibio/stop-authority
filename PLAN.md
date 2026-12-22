# stop-authority: plan

Status: ready for review, v0.1.0.dev0. Beta. No repo, no PyPI upload, nothing published.

## The one-line pitch

You pressed STOP. Did it stop? `stop-authority` checks the places the actions actually go (your Sent folder, your payment log, your API log) and lists everything that still happened after the stop.

## Why this, and why now

The real case behind it: an AI outreach tool was stopped from its own dashboard. It kept sending, about 100 emails after the stop. The only way the owner found out was by opening the Gmail Sent folder by hand.

The tool's own dashboard said "stopped". The Sent folder said otherwise. A stop you cannot check is a hope.

## The gap versus Auditail

Auditail (auditail.io, MIT SDK at github.com/auditailhq/auditail-sdk) is good at the front door for money-moving agents: `guard()` before a payment, limits, human approval, signed receipts and a hash-chained log. We studied only its public SDK and docs. No code was copied.

What it does not do, and what we do:

| | Auditail | stop-authority |
|---|---|---|
| Checks what happened AFTER a stop, from outside evidence | No | Yes (headline) |
| Policy engine and kill switch run locally, open source | No (hosted, proprietary) | Yes |
| A named stop owner; only the owner can lift a stop | No | Yes |
| Blast radius scan of an agent's tools before go-live | No | Yes |
| Focus | Payments | Any agent that sends, writes, deletes, spends or runs code |

Positioning: we are not a competitor to a payments gate. We are the layer above it: who owns the stop, when they pull it, and proof of what still moved.

## Package name

`stop-authority` (import `stop_authority`, command `stop-authority`). Checked on PyPI Dec 5, 2026: still free (404 on both the JSON API and the simple index, including the `stop_authority` spelling). Also checked Nov 29, 2026. `stop-authority-kit` is free too. Taken, so avoid: `agent-blast-radius` (an AWS reach analyzer), `blastradius` (Terraform graphs), `agentbrake`.

## Core pieces, in priority order

### 1. Post-stop audit (headline)
1. **Record the stop.** Who, when (UTC), scope (all, or channels like email or charge) and why, written to the hash-chained log. `guard.kill()` records it automatically; `stop-authority record-stop` records a stop pressed in any other tool.
2. **Leak check.** Adapters pull outside evidence, read-only:
   - Gmail or any IMAP Sent folder (headers only, opened read-only, PEEK so nothing is marked read).
   - mbox export (for example a Google Takeout of the Sent label).
   - Generic event log: JSON, JSON Lines or CSV with time, channel, action, target, cost.
   - Planned stubs: Stripe charges and refunds, webhook or API gateway logs, MCP proxy log.
   It lists every action after the stop time on the channels the stop covers.
3. **Report.** Verdict, count, first and last action after the stop, recipients or targets, money out, retries, and the blast radius of the leak (channels, effects, reversibility, outside people reached, a leak score).
4. **Live watcher.** Polls the sources and alerts once per new action after the stop. It also warns if a source goes blind.

Honesty rules built into the check:
- An unreadable source means "STOP NOT PROVEN", never a clean result.
- Mail time is the latest of the Date header, Received hops and the server's INTERNALDATE, so mail queued before the stop but sent after it is still caught.
- Actions inside a clock-skew window just before the stop are listed as "too close to call", not dropped.
- A clean result says "nothing seen", not "nothing happened".
- The stop time is read from the log only if the hash chain verifies.

### 2. guard(): a fail-closed gate outside the model
- A named stop owner is required. A blank or a team is refused.
- Allowlist; everything else is denied.
- Approval: only an explicit `True` from the approver counts. No answer, an error or no approver means no.
- Kill switch: anyone may pull it; only the owner can lift it (optionally with an owner key). State lives in a file outside the model, so every process sees it. An unreadable switch counts as pulled.
- No record, no action: if the log cannot be written, the action is denied.
- Ships as a decorator and as a Google ADK `before_tool_callback`.
- Optional pre-call cost cap (`cost_cap`): before a step runs, refuse it if spent + reserved + worst-case cost would go over the cap; exactly on the cap is allowed. The worst case is held until `settle()` records the actual cost. Unsettled or crashed steps keep the hold; settling twice changes nothing. Missing or unusable costs and unreadable spend state are refused. Cap refusals have their own codes and are logged as a system failure. State is locked across threads and processes and survives a restart. The cost cap needs stop-authority 0.2.0 or later (`pip install -U stop-authority`). The stop, allowlist and approval checks run before the spend lock is taken. The stop is read again right before a yes is recorded, with or without a cap, so a stop pulled during a pending approval is refused; a tiny window after that last check remains. Holds, settlements and releases are written to the evidence log with the reservation id and worst case, plus the actual amount or the release reason.

### 3. Blast radius scan
Input: an MCP config (with an optional tools/list snapshot per server), OpenAI function specs, or a plain tool list exported from ADK or LangGraph. Output, per tool and per agent: effects (read, write, delete, send, spend, execute, external), reach (self, inside, outside), reversibility, cost tier, score out of 100, and which tools have no stop owner. Credential names are noted; values are never read. In-flight work and time to stop are marked "needs a drill".

### 4. Evidence
JSON Lines log where each entry carries the hash of the one before. Each append reads the last hash and writes the new line under one lock, held across threads and processes, so writers that share the log cannot break the chain. Payloads are stored as a hash, not in full. `stop-authority verify-log` points at the first changed or missing line.

## MVP scope (built now, on this box only)
- Post-stop audit with IMAP, mbox and event-log adapters, report, watcher.
- guard() with owner, allowlist, approval, kill switch, ADK callback.
- Blast radius scan with markdown and JSON output.
- Hash-chained log and verifier. CLI for all of it.
- 154 tests, 95% line coverage (coverage last measured at 38 tests). No dependencies, except `tzdata` on Windows only (from 0.2.1).

## Out of scope for now
- Stripe, webhook and MCP proxy adapters (stubs only; v0.2).
- An MCP proxy that enforces guard() in front of any server (v0.3).
- Signed receipts, a hosted service, a dashboard, multi-user identity.
- Stopping things itself. It detects and records; the stop is still yours.
- Any certification or compliance claim.

## Risks
- **False comfort.** A clean report only covers the sources given. Mitigated by "nothing seen" wording, "not proven" on any error, and DISCLAIMER.md. Still the biggest risk.
- **Heuristic scan.** Effects come from tool names and descriptions; a badly named tool can be misread. Unknown tools are scored as able to act.
- **Identity is asserted.** "Only the owner can lift" checks a name, plus an optional key. Real identity needs SSO or signing (later).
- **Local log can be deleted whole.** The chain catches edits, not deletion of the whole file. Copy it somewhere else for real use.
- **Gmail access.** IMAP needs an app password. It stays in an environment variable, never on the command line, and is never logged.
- **Name squatting.** `stop-authority` is free today; it is not reserved until something is uploaded.

## Next decisions for Myles
1. Make a GitHub repo for it (private or public)? Not done.
2. Reserve the name with a first upload to PyPI? Not done.
3. Run a real leak check on the old outreach-tool stop using your Sent folder? Needs your yes and an app password you enter yourself.

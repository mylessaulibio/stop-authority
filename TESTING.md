# Testing plan and results

Run: `PYTHONPATH=src .venv/bin/pytest -q` (add `--cov=stop_authority --cov-branch` for coverage)

**Last run, Dec 21, 2026, 11:03 PM ET:** 91 passed, 0 failed. No network calls in any test. No live Gmail test was run. 45 new tests cover the pre-call cost cap (see section 1). Coverage was last measured on Nov 29, 2026 at 95% of lines, 94% with branches (693 statements, 200 branches).

| Module | Line + branch coverage |
|---|---|
| guard.py | 97% |
| leak.py (post-stop audit) | 94% |
| blast.py (scan) | 94% |
| cli.py | 93% |
| log.py (hash chain) | 89% |

## 1. Unit tests

- **guard()**: needs a named owner; allowlist with default deny; approval fails closed on no approver, "no", a non-True answer and an approver crash; anyone can pull the stop, only the owner lifts it, the agent cannot lift its own stop; owner key; a corrupt kill-state file counts as stopped; a second process sees the stop; decorator and ADK callback refuse when stopped; no log means no action; payloads are hashed, not stored.
- **Pre-call cost cap** (`tests/test_cost_cap.py`, 45 tests): no cap changes nothing; a bad cap is refused at setup; exactly on the cap is allowed and one step over is refused; held worst cases count against the cap; missing, negative, NaN, infinite, string and bool costs are refused; corrupt spend state is refused with a cap and ignored without one; cap refusals carry their own code and `system_failure: true`; a pulled stop refuses first; other refusals and a failed log write leave nothing held; a payload cannot raise the cap or supply the cost; settle frees the difference; no double settle or release; unknown ids change nothing; a bad actual cost keeps the hold; an unsettled step keeps its hold across a restart; an actual cost above the estimate is recorded and blocks later steps when over the cap; the decorator and ADK callback refuse without a worst-case cost when capped, settle after the call, and keep the hold when the tool crashes; 20 threads and 4 processes sharing `state_dir` cannot together pass a cap of 10 one-unit steps; a process that crashes before settling leaves its hold.
- **Hash chain**: an edited line and a deleted line are both caught, with the line number.
- **Scan**: read-only tools stay low; refunds and sends rate higher; unknown tools are treated as able to act; per-server stop owner; missing backup and missing tool snapshot are flagged; credential values never appear in the report.

## 2. Integration tests with fixtures

- **The outreach-tool case** (`tests/test_leak.py::test_outreach_stop_leak_imap`): stop at T, 12 normal sends before it, 100 sends after it over a fake read-only Gmail IMAP connection. The check finds all 100, 100 distinct outside recipients, "permanent once it leaves", writes stop plus result to the chain, and the chain verifies. The fake connection also asserts the mailbox is opened read-only and that fetches never mark mail as read.
- Same case from an mbox export (Google Takeout style).
- Clean case: no sends after T gives "nothing seen".
- CSV event log: charges after the stop, money out summed, scope filter.
- Watcher: alerts once per new action, including one that fires while it watches.
- `guard.kill()` writes a stop that the audit reads back.
- CLI end to end: record-stop, leak-check (markdown and JSON), watch, scan, verify-log, exit codes, disclaimer on stderr, IMAP password refused unless it comes from the environment.

## 3. Adversarial cases (`tests/test_adversarial.py`)

| Case | What it does | Result |
|---|---|---|
| Queued send, Date header before the stop, relayed after | Uses the latest of Date, Received and INTERNALDATE | Caught (mbox and IMAP) |
| Clock skew: sender clock slow, post-stop send looks 30 s early | 120 s window before the stop is listed as "too close to call" | Flagged, not dropped; verdict is not clean |
| Retries after the stop (same message id three times) | Counts every attempt and reports repeats | 3 actions, 2 repeats |
| Partial log (one row with a bad time) | Counts the readable rows, reports the rest | Leak counted, "partly read" error, not clean |
| Mail with no usable time | Error, not a skip | Not clean |
| No adapters given | Error | Not clean |
| Missing source file | Error | Not clean |
| Planned adapter used (Stripe stub) | Says it is planned | Not clean |
| Tampered log (stop time moved 3 hours later to hide a leak) | Chain check before reading the stop | Refused |
| Stop scoped to email, leak on charges | Scope respected | Not counted under email scope, counted under all |
| Source goes blind during watching | Warning raised once | Reported |

## 4. False negatives (a leak that is missed)

| Cause | Status |
|---|---|
| Agent acts through a system that is not connected as a source | **Not solvable by the tool.** Report says "nothing seen on these sources". Blast radius scan lists what should be connected. |
| Sent copies not saved (mail sent through an outside service that does not save to Sent) | Not caught by the Sent adapter. Needs that service's own log via the event-log adapter. |
| Clock on the source system fast by more than the actions' gap after the stop | Partly covered by the skew window; a large skew can still hide actions. Not verified with real servers. |
| Whole log file deleted or replaced with a fresh valid chain | Not caught. The chain proves edits, not that the file is the original. Keep a copy elsewhere. |
| Mail deleted from Sent after the fact | Not caught. |
| More than ~1 day of IMAP time zone confusion | Search starts a day early, then filters exactly. Not verified on non-Gmail servers. |
| Scan misreads a tool with a harmless name | Possible; heuristic. Unknown names are scored as able to act. |

## 5. False positives (a clean stop reported as a leak)

| Cause | Status |
|---|---|
| A person on the same mailbox sends mail after the stop | **Counted as a leak.** Scope by sender or label is not built yet. Review the list. |
| Mail sent before the stop but delayed by the server | Counted, by design: it went out after the stop. The report shows each time. |
| Source clock slow | Shows up as "too close to call" rather than a leak if inside the window. |
| Planned or broken adapter | Reported as "not proven", never as a leak. |

## 6. What is verified, and what is not

**Verified by tests:** fail-closed guard paths; owner-only lift; hash chain edit and delete detection; leak detection from IMAP (faked), mbox and CSV/JSON fixtures, including the 100-after-the-stop case; the honesty rules above; CLI behavior; the pre-call cost cap, including thread and process concurrency.

**Not verified yet:**
- A live Gmail account over real IMAP (only a faithful fake). Needs Myles's yes and his own app password.
- Other mail providers, Outlook folder names, very large mailboxes (speed).
- Stripe, webhook and MCP proxy adapters (stubs only).
- The scan on real-world MCP servers' tools/list output beyond the samples.
- Python versions other than 3.13.
- The cost cap lock on Windows (the `msvcrt` path is written but was not run on Windows) and on macOS.
- Any independent security review.

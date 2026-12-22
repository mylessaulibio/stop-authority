# Testing plan and results

Run: `PYTHONPATH=src .venv/bin/pytest -q` (add `--cov=stop_authority --cov-branch` for coverage)

**Weekly platform tests added, Dec 22, 2026, about 7:00 to 7:45 AM ET:** `.github/workflows/platform-tests.yml` runs `python -m pytest` from a checkout on ubuntu-latest, macos-latest and windows-latest, with Python 3.10 and 3.13. Results on the branch before merge: Ubuntu 26.04, Python 3.10.22 and 3.13.18: 154 passed, 0 failed, 0 skipped. macOS 26.7.3 arm64, Python 3.10.11 and 3.13.17: 154 passed, 0 failed, 0 skipped. Windows Server 2025, Python 3.13.17: 151 passed, 0 failed, 3 skipped. Windows Server 2025, Python 3.10.11: 151 passed, 0 failed, 3 skipped in three runs, and one run with 1 failed, 150 passed, 3 skipped. The failure was `test_processes_writing_the_log_without_a_cap_keep_the_chain`, which found 99 of 100 log entries written by 4 processes. Cause, found on Dec 22, 2026: in `locks.py`, `file_lock()` writes one byte into a new, empty lock file on Windows before it takes the lock. When several processes start together, another process can already hold the lock on that byte, and the write's flush then raises `PermissionError` outside the retry loop in `lock_file()`. The guard catches it and returns `log_error`, so the action is refused and not recorded. The same scenario was repeated on Windows with a fresh state folder each time, 1,500 attempts on Python 3.10 and 1,500 on Python 3.13. It failed with 99 of 100 entries 1 time on Python 3.10 and 7 times on Python 3.13, each time with that `PermissionError` on a process's first guarded call, all process exit codes 0, and no allowed action without a log entry. That bug is present in 0.2.1. The fix went into 0.2.2 on Dec 22, 2026: the byte is written with `os.write`, and a `PermissionError` is retried for up to 30 seconds. With the fix, on a temporary test branch, the same scenario failed 0 times in 2,400 attempts on Windows, 1,200 each on Python 3.10 and 3.13, and the full suite passed on both (151 passed, 3 skipped). If the lock file is empty and cannot be written at all, the code now retries for up to 30 seconds and then raises, instead of raising at once. The test was not changed. The 3 skipped tests need POSIX file permissions. Some macOS jobs were canceled by GitHub without running, after waiting about 30 minutes for a runner; each macOS combination still ran and passed at least once.

**Release 0.2.1 check, Dec 22, 2026, about 5:40 to 5:50 AM ET:** the built 0.2.1 wheel and the sdist were installed in clean environments, and the suite was run against the installed package, from a copy of `tests`, `examples` and `reports` with no `src` folder beside it. Linux: 154 passed, 0 failed, 0 skipped on Python 3.10, 3.11, 3.12 and 3.13, for both the wheel and the sdist. On 3.13 the wheel suite passed 3 more runs in a row. `tzdata` was not installed in any Linux environment. macOS (GitHub Actions macos-latest, arm64, Python 3.13): 154 passed, 0 failed, 0 skipped, three runs, against the installed wheel. `tzdata` was not installed. Windows (GitHub Actions windows-latest, Python 3.13 and 3.10): 151 passed, 0 failed, 3 skipped, three runs each. The wheel was installed in a clean virtual environment with no manual `tzdata` step and without the test extra; pip reported `Collecting tzdata (from stop-authority==0.2.1)`, and `tzdata` 2026.6 was installed. The leak-check report with the default America/New_York time zone was written, with times shown in EST. The test that kills a process between hold and settle passed with `proc.kill()`. The 3 skipped tests need POSIX file permissions. Upgrade from PyPI 0.2.0 to the 0.2.1 wheel: logs, stop state and cost cap state written by 0.2.0 were read correctly, the stop was still honored, and the chains stayed intact, on Linux 3.10 and 3.13, macOS 3.13 and Windows 3.13 and 3.10. Concurrent log writers (4 processes) kept the chain intact with every line, without and with a cost cap, on macOS 3.13 and Windows 3.13 and 3.10.

**Release 0.2.0 check, Dec 22, 2026, about 12:05 to 12:25 AM ET:** the built 0.2.0 wheel and the sdist were installed in clean environments, and the suite was run against the installed package, from a copy of `tests`, `examples` and `reports` with no `src` folder beside it. Linux: 154 passed, 0 failed on Python 3.10, 3.11, 3.12 and 3.13, for both the wheel and the sdist. On 3.13 the wheel suite passed 5 runs in a row and the sdist suite 3 runs in a row. macOS (GitHub Actions macos-latest, arm64, Python 3.13): 154 passed, 0 failed, against the installed wheel and in the checkout (three runs). Windows (GitHub Actions windows-latest, Python 3.13 and 3.10): 150 passed, 1 failed, 3 skipped. The failure is `test_hold_survives_a_process_killed_between_hold_and_settle`, which calls `signal.SIGKILL`; Windows Python has no `SIGKILL`, so the test itself cannot run there. The same check with `proc.kill()` (TerminateProcess on Windows) passed on 3.13 and 3.10: the hold stayed reserved and the next step was refused as `cost_cap_exceeded`. The 3 skipped tests need POSIX file permissions. Windows has no system time zone database, so the leak-check report tests need the `tzdata` package there; with `tzdata` installed they passed. Concurrent log writers (4 processes) kept the chain intact with every line, without and with a cost cap, on Linux 3.10 to 3.13, macOS 3.13 and Windows 3.13 and 3.10.

**Earlier run, Dec 21, 2026, 11:21 PM ET:** 154 passed, 0 failed, on each of three runs in a row. No network calls in any test. No live Gmail test was run. 108 tests cover the pre-call cost cap and the review fixes to the evidence log and the stop check (see section 1). Coverage was last measured on Nov 29, 2026 at 95% of lines, 94% with branches (693 statements, 200 branches).

| Module | Line + branch coverage |
|---|---|
| guard.py | 97% |
| leak.py (post-stop audit) | 94% |
| blast.py (scan) | 94% |
| cli.py | 93% |
| log.py (hash chain) | 89% |

## 1. Unit tests

- **guard()**: needs a named owner; allowlist with default deny; approval fails closed on no approver, "no", a non-True answer and an approver crash; anyone can pull the stop, only the owner lifts it, the agent cannot lift its own stop; owner key; a corrupt kill-state file counts as stopped; a second process sees the stop; decorator and ADK callback refuse when stopped; no log means no action; payloads are hashed, not stored.
- **Pre-call cost cap** (`tests/test_cost_cap.py`, 108 tests): no cap changes nothing; a bad cap is refused at setup; exactly on the cap is allowed and one step over is refused; held worst cases count against the cap; missing, negative, NaN, infinite, string and bool costs are refused; corrupt spend state is refused with a cap and ignored without one; cap refusals carry their own code and `system_failure: true`; a pulled stop refuses first; other refusals and a failed log write leave nothing held; a payload cannot raise the cap or supply the cost; settle frees the difference; no double settle or release; unknown ids change nothing; a bad actual cost keeps the hold; an unsettled step keeps its hold across a restart; an actual cost above the estimate is recorded and blocks later steps when over the cap; the decorator and ADK callback refuse without a worst-case cost when capped, settle after the call, and keep the hold when the tool crashes; 20 threads and 4 processes sharing `state_dir` cannot together pass a cap of 10 one-unit steps; a process that crashes before settling leaves its hold. Review fixes: 4 processes writing the log without a cap, 8 threads writing the log, and processes mixing guard, kill and lift all keep the chain and every line; a log lock that cannot be taken refuses the action and holds nothing; a stop pulled during a pending approval, from a thread or another process, is refused as `stopped` with nothing held, with and without a cap; a slow approver does not block another step under a cap; a process killed with SIGKILL between hold and settle leaves its hold after a restart; settlements and releases are in the evidence log with the reservation id, worst case, and actual amount or release reason. Second review fixes: `guarded()` rejects async, generator and async generator functions, including `functools.partial` and callable objects, when a cap or cost argument applies, and is unchanged with no cap and no cost arguments; a normal function that returns a coroutine, awaitable, generator or async generator keeps the worst-case hold, raises `TypeError`, and the returned object is closed; parallel ADK callbacks with `function_call_id` keep separate ids, and a missing or unwritable state leaves the hold open; with no cap, a read-only folder without a log lock file is still allowed, and a read-only lock file is still locked; with a cap, the read-only folder without a lock file is still refused; a worst case too large to add up is `cost_invalid`. The ADK callback tests use stand-in context objects, not real Google ADK.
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

**Verified by tests:** fail-closed guard paths; owner-only lift; hash chain edit and delete detection; leak detection from IMAP (simulated), mbox and CSV/JSON fixtures, including the 100-after-the-stop case; the honesty rules above; CLI behavior; the pre-call cost cap, including thread and process concurrency; the evidence log chain under concurrent writers; a stop pulled during a pending approval.

**Not verified yet:**
- A live Gmail account over real IMAP (only a faithful fake). Needs Myles's yes and his own app password.
- Other mail providers, Outlook folder names, very large mailboxes (speed).
- Stripe, webhook and MCP proxy adapters (stubs only).
- The scan on real-world MCP servers' tools/list output beyond the samples.
- On Windows: the read-only folder and read-only lock file cases (those 3 tests need POSIX permissions).
- A stop pulled in the tiny window after the last stop check, before the step acts. That call cannot see it.
- Any independent security review.

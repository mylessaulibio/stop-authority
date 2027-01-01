# Changelog

## 0.2.7 (1 January 2027)

- README: replace the 30-second start with a copy-and-paste 60-second demo

## 0.2.6 (31 December 2026)

- README: add star and feedback lines

## 0.2.5 (29 December 2026)

Fixes from a security review of 0.2.4.

- Missing mbox: a missing or mistyped `--mbox` path was created as an empty file, and the check reported NOTHING SEEN with exit 0. It is no longer created, and the result is STOP NOT PROVEN with exit 2, in `leak-check`, `watch` and the library. A folder or an unreadable file as the mbox was already STOP NOT PROVEN.
- `watch` exit code: `watch` warned when a source could not be read, but exited 0. It now exits 2. A real leak still exits 2. Exit codes are listed in the README.
- Kill file and stop marker: deleting the kill file, or rewriting it to say not killed, lifted the stop with no owner check. `kill()` now creates a uniquely named stop marker `<agent_id>.stop.hold.<id>` immediately with no lock so the stop takes effect at once. It then waits at most 0.5 s for the kill switch lock, writes `<agent_id>.kill.json` (atomically with a direct-write fallback if temp/replace fails), logs the stop, and prunes older markers under the lock. The guard checks for any stop marker (including legacy `<agent_id>.stop.hold`) and checks its own log when the kill file is missing or says not killed, and stays stopped if any marker is present, `state_dir` cannot be listed, or the log shows a stop with no owner lift after it. A kill file whose `killed` value is not true or false counts as stopped. Marker matching checks only the exact legacy name and suffixes matching `kill()`'s `<ns>-<pid>-<32hex>` format, so agents with overlapping names (such as `bot` and `bot.stop.hold.x`) cannot collide or delete each other's files. An owner `lift()` refuses directory markers up front, removes only the exact markers it saw when it started, writes `killed: false` with a unique `lift_id` (which keeps the guard stopped until that `lift_id` is logged), and then under the log lock checks for any newer marker and logs `lift` (or restores `kill.json` and logs `lift_superseded`), returning `True` if lifted or `False` if overtaken by a newer stop. Limit: whoever can delete or rewrite all of the state files (`<agent_id>.kill.json`, any `<agent_id>.stop.hold*` markers, and `<agent_id>.log.jsonl`) can still clear a stop. Keep `state_dir` outside the agent's write access.
- Log tail: entries removed from the end of the log still pass `verify-log`, because the chain alone cannot show it. New optional checkpoint: `verify-log --checkpoint` prints the entry count and head hash. Save them outside the log, then `verify-log --expect-entries N --expect-head HASH` fails if entries were removed from the end. Without a checkpoint, the limit stays.
- Later stop: a later `record-stop` for the same agent moved the start time forward and could hide an earlier leak. If more than one stop is recorded and no owner lift is recorded between them, the check now starts at the earlier stop. If an owner lift is recorded between them, the latest stop is used. Either way the report shows the stops and a warning goes to stderr. The report note and the README now say a later stop alone cannot hide an earlier leak. A forged `lift` entry between two stops still moves the start to the latest stop. The warning still lists every stop time.
- Hardening: an `agent_id` with a path separator or `..` is refused. Line breaks and pipes in report text, such as a subject line, can no longer add lines or columns to the report. A cost of NaN or infinity in an event log is reported as a source that was partly read, and is not printed as nan.
- Behavior changes: `watch` exits 2 instead of 0 when a source could not be read. A missing kill file after a recorded stop now means stopped. `load_stop` can return an earlier stop when several are recorded. `agent_id` values with `/`, `\` or `..` are refused. State and logs written by 0.2.4 are read as before. An owner lift with a damaged guard log now raises `RuntimeError` instead of returning. An existing empty mbox file, or a file that is not an mbox, is now STOP NOT PROVEN with exit 2 instead of NOTHING SEEN with exit 0. `watch --iterations` below 1 is now a usage error. A checkpoint with only one value, or a negative count, is now a usage error. Ctrl-C in `watch` exits 0 or 2 instead of ending with a traceback.
- Stop limits: whoever can write `state_dir` can still clear a stop by deleting or rewriting `<agent_id>.kill.json`, deleting all `<agent_id>.stop.hold*` markers, and either deleting, cutting back, replacing, or appending a `lift` entry to `<agent_id>.log.jsonl`. The log does not prove who wrote a lift. Keep `state_dir` outside the agent's write access. If `state_dir` is read-only and there is no writable `<agent_id>.kill.json`, `kill()` cannot save the stop on disk, raises `PermissionError`, and actions may still be allowed. After downgrading to 0.2.4, a stop held only by a stop marker (or with `<agent_id>.kill.json` missing or set to `killed: false`) reads as allowed because 0.2.4 ignores markers and the log.
- Owner lift with a damaged log: if the guard log does not verify, cannot be read or written, or is not a file, `lift()` now raises `RuntimeError` that names the problem, and changes nothing. Before, it returned without error, or failed with a traceback, while the agent stayed stopped, and it wrote `killed: false` to the kill file. The agent stays stopped either way. The README says how the owner recovers.
- Empty or non-mbox file: an existing `--mbox` file that is empty, or that is not an mbox, was read as NOTHING SEEN with exit 0. It is now STOP NOT PROVEN with exit 2, in `leak-check`, `watch` and the library. A valid mbox with no messages after the stop is still clean.
- `watch --iterations`: 0 or a negative value read no source and exited 0. It is now a usage error, exit 2. The library `watch()` raises `ValueError` for iterations below 1.
- Checkpoint: `verify-log` with only one of `--expect-entries` and `--expect-head`, or with a negative `--expect-entries`, is now a usage error, exit 2. Always pass both values. The library `verify()` raises `ValueError` for the same cases.
- Ctrl-C: stopping `watch` with Ctrl-C no longer prints a traceback. It exits 0 if no alert fired and every source was read, and 2 if an alert fired or a source could not be fully read.
- Kill and lift at the same time: `kill()` and `lift()` previously wrote the kill file in place with no shared lock, which could mix two writes together. `kill()` now writes a uniquely named `<agent_id>.stop.hold.<id>` marker immediately with no lock so the stop takes effect at once, tries the shared kill switch lock for at most 0.5 s (across threads and processes, and 0 s if the same thread already holds it, such as in a signal handler), writes the kill file atomically with a direct-write fallback on `OSError`, ensures its marker is on disk, logs the stop, and prunes older markers under the lock. `lift()` snapshots the markers present when it starts, verifies the guard log under the log lock so concurrent `guard()` writes cannot trigger a false damaged-log error, refuses any directory marker before changing files, unlinks only the snapshotted markers, writes `kill.json` with `killed: false` and a unique `lift_id` (kept fail-closed until logged), then under the log lock checks for any newer marker and logs `lift` (or restores `kill.json` and logs `lift_superseded`), returning `True` if lifted or `False` if overtaken by a newer stop. If any step fails or crashes before the final log append, no `lift` entry is written and the agent stays stopped; if the final log append fails, `kill.json` is restored to stopped and `RuntimeError` is raised so the owner can fix the log and retry. Stale `.<agent_id>.kill.<rand>.tmp` regular files older than 60 seconds (with a dot-free random suffix) are cleaned up automatically.
- Malformed or missing `stop_at` in a stop record: `load_stop()` now raises `ValueError` for a missing, null, boolean, or unreadable `stop_at` in any stop entry, and `leak-check` and `watch` print `STOP NOT PROVEN` and exit 2 with no traceback, so a bad later stop can never hide an earlier leak.
- UTF-8 BOM before an mbox file: reported as STOP NOT PROVEN (exit 2) with a clear reason explaining that Python's mbox reader skips the first message when a UTF-8 BOM is present.
- Moved or cleared log: after an owner lift done with 0.2.5, moving, emptying or deleting `<agent_id>.log.jsonl`, or copying `<agent_id>.kill.json` to another machine without the log, stops the agent until the owner calls `lift()` again. In 0.2.4, the agent kept running if the log was moved or deleted after a lift.
- Archive the log: pause the agent and every process that uses the log, and go on only if the agent is allowed to run. Copy the log to an archive folder, check that the copy is identical, and check it with `stop-authority verify-log`. Move the original log to a second new file in the archive folder and check that it matches the copy. Keep everything paused until the lift is done, because moving the log does not stop an agent that was never stopped, or one whose last lift was done with 0.2.4. Then the owner calls `lift()` and checks that it returns `True` and the agent is allowed to run. The new log starts with that lift. Keep the archive, which holds the earlier stops.
- Speed: each `guard()` check reads the whole log, so checks slow down as the log grows. Measured on one Linux machine, a check took about 0.3 seconds at 10,000 entries and 2.8 seconds at 100,000, against 0.03 and 0.36 seconds in 0.2.4. To start a new, shorter log, follow the archive steps above.
- Names that differ only by case: on case-insensitive filesystems (Windows and default macOS), stop markers and log matching now ignore case. Agent IDs such as `Bot` and `bot` share one stop state there, so a stop is not missed.
- Windows names: `agent_id` values with characters or device names Windows cannot store are refused there with `ValueError`.
- Saving a stop: if a long path blocks the unique marker, `kill()` uses the shorter `<agent_id>.stop.hold` marker. If both kill-file writes fail, `kill()` still tries to write the marker and the log, then raises an error. It raises an error if no marker can be written while the switch lock is busy.
- Newer stops: `lift()` now also checks the log for a newer stop before it records `lift`.
- Stop during a lift: in 0.2.4, a `lift()` could overwrite a `kill()` running at the same time, because there was no switch lock or stop marker. `lift()` now records the log size and takes a snapshot of the stop markers first. It then verifies the log, and refuses if the log shrank, was replaced or was removed. `kill()` writes a new marker after the kill file. It writes another after the log step if it did not hold the lock or if the kill file or log write failed. A stop still running at the snapshot, or started after it, leaves the agent stopped once it finishes, even if the log write fails. The README lists two remaining limits.
- Files open in another program: on Windows, `lift()` and cost saves retry for up to 1.5 seconds per file. `lift()` also clears the read-only setting on regular marker files.
- Locks and files: lock code now tells a busy lock from known permanent lock and write errors. Text files are read and written as UTF-8, and `cli.py` closes its output files.
- Tests: added `tests/test_fixes_025.py`, `tests/test_vv_fixes_025.py`, `tests/test_kill_lift_race_025.py`, `tests/test_kill_fail_closed_025.py`, `tests/test_lift_stop_interleavings_025.py`, `tests/test_rc4_fixes_025.py`, `tests/test_windows_fixes_025.py`, and `tests/test_rc9_fixes_025.py`.

Beta, not certified. It detects and records. It does not guarantee that an agent stops.

## 0.2.4 (26 December 2026)

README front door update. No code changes.

- README: a "Try it in 30 seconds" block at the top, with pip install stop-authority and a short Python example using the guard.
- README: direct links near the top to the Brake Drill self-check, aihabits.ai/contact and GitHub Issues.
- Project links on PyPI now include the Brake Drill and the contact page.
- Tests: full suite on Linux with Python 3.13: 195 passed.

Beta, not certified. It detects and records. It does not guarantee that an agent stops.

## 0.2.3 (23 December 2026)

Blast radius scan fixes. No change to the guard, the evidence log, the cost cap, or decisions outside the scan.

- Wide or proxy tools are now rated at least high (50) and carry a note, "wide tool: can reach anything its host can". This covers tools that run commands or code they are given (bash, shell, exec, run_command, python and similar) and tools that pass work to other tools or agents (call_mcp, call_tool, names like rea_call_tool, invoke, task, delegate, dispatch, spawn_agent). The match is on the tool name, so words like search, find or list in the description no longer lower them, and a readOnlyHint annotation no longer lowers them either.
- "pay" no longer matches "payload" or "payloads", so tools that mention payloads are no longer given a spend effect.
- A tool with "list" in its name, such as havoc_list_listeners or ref_list, is now treated as a read, the same way a tool whose name starts with "list" already was. Its description is not read for other effects.
- The markdown report has a short coverage note: the scan reads tool names, descriptions and MCP annotations only.
- Compatibility: function signatures and the JSON fields are unchanged. Scores and effects change for the tools above, so saved scan reports from earlier versions can differ from new ones.
- Known limits: wide tools are found by name, so a wide tool with an unusual name can still be missed. The scan still rates tools by words, so other word matches can still over-rate or under-rate a tool.
- README: the PyPI page now shows the current README, with the line on testing on Windows, macOS and Linux and the "Want this running in-house?" section.
- Tests: added `tests/test_scan_wide_and_list.py` (41 tests). Full suite on Linux with Python 3.13: 195 passed.

Beta, not certified. It detects and records. It does not guarantee that an agent stops.

## 0.2.2 (22 December 2026)

Windows log fix. No change to decisions or to the log format.

- Windows fix: on Windows, `file_lock()` in `locks.py` writes one byte into a new, empty lock file before it takes the lock. When several processes start together and the lock file is new, another process can already hold the lock on that byte, and the write can raise `PermissionError` outside the retry loop. The guard then refuses the action with `log_error`, and that refusal is not written to the log. The bug is present in 0.2.1. On Dec 22, 2026, the same test scenario was repeated on Windows with a fresh state folder each time: 0.2.1 failed 8 times in 3,000 attempts, 1 time in 1,500 on Python 3.10 and 7 times in 1,500 on Python 3.13. In every failure the refused action was not logged. No allowed action went unrecorded in any attempt, and the chain stayed intact. The byte is now written with `os.write`, and a `PermissionError` is retried for up to 30 seconds, like the lock itself. With the fix, the scenario failed 0 times in 2,400 attempts on Windows, 1,200 each on Python 3.10 and 3.13.
- Change to know about: if the lock file is empty and cannot be written at all, for example a read-only handle on an empty file, the code now retries for up to 30 seconds and then raises, instead of raising at once. The action is still refused either way.
- Tests: added `platform-tests.yml`, which runs the test suite on Linux, macOS and Windows with Python 3.10 and 3.13, on every push to `main` and every pull request, on manual runs, and once a week on Mondays. It has read-only permissions and never publishes.

Beta, not certified. It detects and records. It does not guarantee that an agent stops.

## 0.2.1 (22 December 2026)

Windows fix. No change to decisions or to the log format.

- Windows: `tzdata` is now installed with stop-authority on Windows only (`tzdata; sys_platform == 'win32'`). Windows has no system time zone database, so in 0.2.0 a leak-check report on Windows failed with a missing time zone error unless `tzdata` was installed by hand. On Linux and macOS nothing new is installed.
- Tests: `test_hold_survives_a_process_killed_between_hold_and_settle` now kills the process with `proc.kill()`, which works on Windows too. On POSIX it still checks that the process ended from `SIGKILL`. The checks on the surviving hold are unchanged.

Beta, not certified. It detects and records. It does not guarantee that an agent stops.

## 0.2.0 (22 December 2026)

Adds the optional pre-call cost cap and fixes two bugs in the evidence log and the stop check. Needs Python 3.10 or later.

Changes to know about before you upgrade:

- New `.lock` file. The evidence log now writes under a lock, so a `<log file>.lock` file is created next to every evidence log, even with no cost cap. Logs and stop state written by 0.1.0 are still read as before.
- If the log lock cannot be taken, the action is refused. With no cost cap there is one exception: a folder that cannot be written and has no log lock file yet still writes the entry without the lock, as 0.1.0 did.
- With no `cost_cap`, decisions are the same as in 0.1.0, apart from the lock above.

- Optional pre-call cost cap for `guard()`: set `cost_cap`, pass `worst_case_cost` before each step, and `settle()` it to the actual cost after. A step is refused before it runs if spent + reserved + worst case would go over the cap. Cap refusals have their own codes and are logged as a system failure. Spend state is shared safely across threads and processes and survives a restart.
- New tests for the cost cap, including thread and process concurrency and a crash before settling.
- New example `examples/cost_cap.py`.
- Fix: the evidence log could break its hash chain when several processes wrote to it at once, and could lose a line. Reading the last hash and writing now happen under one lock across threads and processes, for every writer. The log format is unchanged. If the log lock cannot be taken, the action is refused.
- Fix: a stop pulled while an approval was pending was missed, and the action could still be allowed. The stop is now read again right before a yes is recorded, with or without a cost cap, and the call is refused as `stopped`. A tiny window after that last check remains.
- The stop, allowlist and approval checks now run before the spend lock is taken, so a slow approval does not hold up other steps under a cost cap.
- `guarded()` and cost accounting: decorating an `async def`, generator or async generator function (including `functools.partial` and callable objects with such a `__call__`) raises `TypeError` when a cost cap is set or a cost argument is given, because the body has not run when the call returns. A normal function that returns a coroutine, awaitable, generator or async generator keeps its hold at the worst case and raises `TypeError`; the returned object is closed so its body does not run. Use `guard()` and `settle()` for async work. With no cap and no cost arguments, `guarded()` is unchanged.
- The ADK before-tool callback also stores the reservation id under `stop_authority_reservation_id:<function_call_id>` when the context has a `function_call_id`, so parallel tool calls keep their own ids.
- With no cost cap, a read-only folder where the log lock file is missing and cannot be created no longer turns the decision into `log_error`; the entry is written without the lock, as before. A log lock file that exists but is not writable is locked through a read-only handle.
- A worst-case cost too large to add up, such as `Decimal("1E+1000000")`, is refused as `cost_invalid` with a reason that says it is too large, instead of `cost_state_error` blaming the lock.
- Releases are now logged as `cost_release` entries with the reservation id, the worst case and the release reason. Settlements were already logged as `cost_settle` entries with the reservation id, the worst case and the actual amount.

- You can now run the command line with `python -m stop_authority`, the same as the `stop-authority` script. Handy when the script is not on your PATH.
- New test for `python -m stop_authority --help`.

Beta, not certified. It detects and records. It does not guarantee that an agent stops.

## 0.1.0 (7 December 2026)

First PyPI release of stop-authority.

- Install: `pip install stop-authority`
- Package: https://pypi.org/project/stop-authority/0.1.0/

Beta, not certified. It detects and records. It does not guarantee that an agent stops.

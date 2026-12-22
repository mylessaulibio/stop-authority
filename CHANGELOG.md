# Changelog

## Unreleased

- Tests: added `platform-tests.yml`, which runs the test suite on Linux, macOS and Windows with Python 3.10 and 3.13, on every push to `main` and every pull request, on manual runs, and once a week on Mondays. It has read-only permissions and never publishes. The README states the Dec 22, 2026 results, including one failed Windows run on Python 3.10. The cause of that failure was later reproduced on Windows: a `PermissionError` while a new log lock file is first written, which makes the guard refuse the action with `log_error`. No allowed action went unrecorded. No fix is released yet.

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

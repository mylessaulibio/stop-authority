# stop-authority

[![PyPI version](https://img.shields.io/pypi/v/stop-authority.svg)](https://pypi.org/project/stop-authority/)
[![Platform tests](https://github.com/mylessaulibio/stop-authority/actions/workflows/platform-tests.yml/badge.svg?branch=main)](https://github.com/mylessaulibio/stop-authority/actions/workflows/platform-tests.yml)
[![Python versions](https://img.shields.io/pypi/pyversions/stop-authority.svg)](https://pypi.org/project/stop-authority/)
[![License: MIT](https://img.shields.io/pypi/l/stop-authority.svg)](https://github.com/mylessaulibio/stop-authority/blob/main/LICENSE)
[![GitHub release](https://img.shields.io/github/v/release/mylessaulibio/stop-authority.svg)](https://github.com/mylessaulibio/stop-authority/releases)

**You pressed STOP. Did your AI agent stop?** stop-authority shows what it did afterward, refuses its next action, and finds out how much it can reach.

If this helped you, a star helps others find it.

Using it? Tell us in one line by [opening an issue](https://github.com/mylessaulibio/stop-authority/issues/new).

```bash
pip install stop-authority
```

Tested on Windows, macOS and Linux. [See the test runs](https://github.com/mylessaulibio/stop-authority/actions/workflows/platform-tests.yml).

## Try it in 60 seconds

Needs Python 3.10 or newer. Copy and paste these two lines. They install the package, allow one action, pull the stop, and show the next action refused.

```bash
pip install stop-authority
python -c "from stop_authority import StopAuthority; sa = StopAuthority('support-bot', stop_owner='Jordan Lee', allow=['read_ticket']); print('before stop:', sa.guard('read_ticket').allowed); sa.kill(by='anyone', reason='stop drill'); d = sa.guard('read_ticket'); print('after stop: ', d.allowed); print('reason:     ', d.reason)"
```

Output:

```
before stop: True
after stop:  False
reason:      stopped by anyone: stop drill
```

Run it in an empty folder. The stop is saved in that folder, so a second run there starts with the stop still on.

Anyone can pull the stop. Only the named stop owner can lift it.

**Not ready to install?** Take the free, private [Brake Drill self-check](https://killswitch.aihabits.ai/?utm_source=github&utm_medium=readme&utm_campaign=stop-authority). Ten questions, about 60 seconds, no email needed.

**Questions or feedback?** Use [aihabits.ai/contact](https://aihabits.ai/contact.html) or [open an issue](https://github.com/mylessaulibio/stop-authority/issues).

## Why this exists

Pressing stop is not the same as the agent stopping. Queued mail can still go out, a retry can still fire, and a charge can still clear. stop-authority checks the places those actions actually go, such as a Sent folder or a payment log, and puts a gate in front of the next action.

| Part | What it answers | How you use it |
| --- | --- | --- |
| Post-stop audit | What still happened after the stop? | `stop-authority leak-check` |
| Fail-closed `guard()` | Is this next action allowed, and who can lift the stop? | `sa.guard("read_ticket")`, `sa.kill(...)`, `sa.lift(...)` |
| Pre-call cost cap | Would this step push spending over the cap? | `cost_cap=` on `StopAuthority`, then `sa.settle(...)` |
| Blast radius scan | How much can this agent's tools reach? | `stop-authority scan` |
| Evidence log | Can I show the record was not edited? | `stop-authority verify-log` |

The post-stop audit is the main feature.

## Try the post-stop audit

```bash
pip install stop-authority
git clone --depth 1 https://github.com/mylessaulibio/stop-authority.git
cd stop-authority
stop-authority leak-check --agent outreach-tool --by "Owner" --stop-at 2026-11-20T15:00:00Z --mbox examples/sent-after-stop.mbox -o leak-report.md
```

You need the clone for the example Sent folder, since the package doesn't ship it.

If mail went out after the stop, the command writes the report and exits with status 2. That is the finding, not a crash. A clean report means nothing was seen on the sources you connected, not that nothing happened.

For a timed sandbox Stop Test on notional agents, see [stop-test-harness](https://github.com/mylessaulibio/stop-test-harness).

This package checks the places an agent's actions actually go, such as a Sent folder or a payment log, and lists what still happened after the stop. That post-stop audit is the main feature. It also has a fail-closed `guard()` with a named stop owner, and a blast radius scan of an agent's tools.

> **Beta, not certified.** It detects and records. It does not guarantee that an agent stops. It only sees what its sources can see, so "nothing seen" is not "nothing happened". Keep your own controls. See [DISCLAIMER.md](https://github.com/mylessaulibio/stop-authority/blob/main/DISCLAIMER.md).

## Install

```bash
pip install stop-authority
```

The source is also on [GitHub](https://github.com/mylessaulibio/stop-authority).

There are no dependencies, except on Windows: from 0.2.1, `pip install stop-authority` also installs the `tzdata` package there, so leak-check reports can show times in the default America/New_York time zone. Nothing extra needs to be installed by hand.

## Post-stop audit

Record a stop, then check a source for actions after that time.

```bash
stop-authority record-stop --agent outreach-tool --by "Owner" --at 2026-11-20T15:00:00Z --log evidence.jsonl
stop-authority leak-check --agent outreach-tool --log evidence.jsonl --mbox examples/sent-after-stop.mbox
```

The report lists each action after the stop, the targets, and a leak score. A clean report means nothing was seen on the sources you connected, not that nothing happened.

From a checkout, you can build a notional Sent-folder fixture first:

```bash
python examples/make_outreach_leak_fixture.py examples/sent-after-stop.mbox
```

To skip the short Brake Drill line after a leak-check, pass `--no-next` or set `STOP_AUTHORITY_NO_NEXT=1`.

IMAP (any provider): `--imap-user you@example.com` with an app password in `STOP_AUTHORITY_IMAP_PASSWORD`. The mailbox is opened read-only and only headers are read.

## guard()

```python
from stop_authority import StopAuthority
sa = StopAuthority("support-bot", stop_owner="Jordan Lee", allow=["read_ticket"], require_approval=["refund"],
                   approver=my_approver)
if sa.guard("refund", {"amount": 40}):
    ...
sa.kill(by="anyone", reason="bad refund", scope=["charge"])  # anyone can pull it
sa.lift(by="Jordan Lee")                                       # only the owner can lift it
```

The stop is saved in three places in `state_dir`: the kill file (`<agent_id>.kill.json`), a uniquely named marker for each stop (`<agent_id>.stop.hold.<id>`), and the guard's log (`<agent_id>.log.jsonl`). The log records every stop and owner lift. The older marker name, `<agent_id>.stop.hold`, still counts.

`kill()` writes its marker first, without waiting for a lock, so the stop takes effect at once. It then waits up to 0.5 seconds for the kill switch lock, writes the kill file and logs the stop. If it does not get that lock, it continues without it.

From 0.2.5, if the kill file is missing or says the agent is not stopped, the guard also checks the markers and the log. The agent stays stopped if any marker is present, if `state_dir` cannot be listed, or if the log shows a stop with no owner lift after it. So deleting, emptying or rewriting the kill file alone does not lift the stop.

The agent is also stopped if the kill file exists but cannot be read or is not valid, for example if it is empty or its `killed` value is not `true` or `false`.

Only the owner can lift a stop, by calling `lift()`. It removes the markers it saw when it started. If no newer stop is found, it writes `killed: false` and logs the lift. It returns `True` when it completes and no newer stop is present, even if the agent was never stopped.

`lift()` returns `False` if a newer stop arrived during the lift. The newer stop stays active. If the newer stop is found before the lift is logged, the log records `lift_superseded` instead of `lift`. If it arrives after the lift is logged but before `lift()` returns, the log still contains `lift`.

If anyone other than the owner calls `lift()`, or a file or lock error prevents the lift, it raises an error instead of returning `False`.

If file permissions prevent reading the kill file, fix those permissions before calling `lift()`. Otherwise, `lift()` can return `True` and log the lift, while the kill file stays unreadable and the agent stays stopped.

Limits of the stop:

- Keep `state_dir` outside the agent's write access. That is the real protection. Whoever can delete or rewrite all of the state files (`<agent_id>.kill.json`, any `<agent_id>.stop.hold*` markers, and `<agent_id>.log.jsonl`) can still clear a stop in these ways:
  - Delete the kill file and all stop markers, and delete or empty the log.
  - Delete the kill file and all stop markers, and cut the log back to before the stop entry.
  - Delete all stop markers, delete or rewrite the kill file to say not killed, and append a `lift` entry to the log.
  - Delete the kill file and all stop markers, and replace the log with a new valid chain that has no stop for this agent.

  The log does not prove who wrote a lift. Checking the markers and the log raises the bar from one file to all three, and it does not replace keeping `state_dir` outside the agent's write access.
- If `state_dir` is read-only and there is no writable `<agent_id>.kill.json` (or it is read-only), `kill()` cannot save the stop on disk. It raises an error (`PermissionError`), and actions may still be allowed if the log is writable. Make sure the process that pulls the stop can write to `state_dir` (or to an existing kill file).
- Downgrading to 0.2.4: version 0.2.4 reads only `<agent_id>.kill.json` and ignores stop markers and the log. After downgrading to 0.2.4, a stop held only by a stop marker (or with `<agent_id>.kill.json` deleted or set to `killed: false`) reads as allowed.
- Upgrade every process that shares a `state_dir` at the same time. If a 0.2.4 process lifts a stop made by 0.2.5, the 0.2.4 process allows actions while 0.2.5 processes stay stopped.
- If the guard log is damaged, for example an entry was edited or the last line was cut, the agent stays stopped. From 0.2.5, the owner's `lift()` then raises `RuntimeError`, says the log is damaged, and changes nothing, so the lift does not look successful. To recover, copy the damaged `<agent_id>.log.jsonl` somewhere safe as evidence, put back a good copy of the log from before the damage, then lift again. If you have no good copy, keep the damaged log as evidence and ask before you replace it: a missing log lets an owner lift through, but the history is gone.
- A `record-stop` written into the guard's own log counts as a stop for this check, even if `kill()` was never called.
- `agent_id` must be a plain name. From 0.2.5, an `agent_id` with `/`, `\` or `..` is refused, because it could put the state files outside `state_dir`. On Windows, names with characters Windows cannot store (`*`, `?`, `|`, `"`, `<`, `>`, `:`, control characters), a trailing dot or space, or reserved device names (`CON`, `NUL`, `PRN`, `AUX`, `COM1` to `COM9`, `LPT1` to `LPT9`) are also refused. On case-insensitive filesystems (Windows and default macOS), agent IDs that differ only by case share one stop state, so distinct agents sharing a `state_dir` must not differ only by case.
- On Windows, another program can hold one of these files open. `lift()` and cost saves then retry for up to 1.5 seconds per file. If `lift()` still cannot finish, it raises an error and the agent stays stopped. If a cost save still fails, `guard()` refuses the action, or `settle()` returns a failed result. Neither one stops the agent.
- On Windows, the owner's `lift()` clears the read-only setting on regular stop marker files before deleting them.
- If a long path blocks the uniquely named stop marker, `kill()` uses the shorter `<agent_id>.stop.hold` marker instead. It still records the stop in the kill file and the log.
- A lift begins when it takes its snapshot of the stop markers. A `kill()` that finished before the snapshot counts as an earlier stop and may be lifted. A `kill()` that is still running at the snapshot, or starts after it, leaves the agent stopped once it finishes. Until it finishes, a `lift()` running at the same time can briefly allow the agent. There are two cases where the stop can be lost:
  - A crash or power loss ends `kill()` before it finishes. If it had written nothing, there is no stop. If it had written only part of its records, a `lift()` running at the same time can still clear the stop. A crashed `kill()` cannot warn anyone, so check `is_killed()` and pull the stop again if needed.
  - A long path and a failed log write both prevent a new record while another process holds the switch lock. `kill()` then raises an error and warns that the agent may not be stopped.
- If a directory exists at a stop marker path (`<agent_id>.stop.hold` or a valid `<agent_id>.stop.hold.<id>`), the guard stays stopped and `lift()` raises `IsADirectoryError` without changing any files or writing a `lift` entry. Inspect and remove that directory, then lift again.
- A stop called from a signal handler in the same thread while a lift is writing its log entry keeps the agent stopped, but the log can show the lift after that stop.

### Archive the guard log

After an owner lift done with 0.2.5, moving, emptying or deleting `<agent_id>.log.jsonl`, or copying `<agent_id>.kill.json` to another machine without the log, stops the agent until the owner calls `lift()` again. Copy both files to keep the lifted state on another machine. Copying the log alone, and leaving the original in place, does not stop the agent.

Each `guard()` check reads the whole log, so checks slow down as the log grows. Measured on one Linux machine, a check took about 0.3 seconds at 10,000 entries and 2.8 seconds at 100,000, against 0.03 and 0.36 seconds in 0.2.4. To start a new, shorter log, archive the log as follows.

1. Pause the agent and every process that uses this log, and keep them paused until step 4 is done. Go on only if the agent is allowed to run now, because the last step lifts the stop.
2. Copy the log to an archive folder and check the copy. These Linux shell commands run from the folder that holds `state_dir`. Change the names to match yours, and use a new archive file name each time.

   ```bash
   mkdir -p ../stop-archive
   cp -n .stop_authority/support-bot.log.jsonl ../stop-archive/support-bot-1.log.jsonl
   cmp .stop_authority/support-bot.log.jsonl ../stop-archive/support-bot-1.log.jsonl &&
     stop-authority verify-log ../stop-archive/support-bot-1.log.jsonl
   ```

3. Go on only if `cmp` printed nothing and `verify-log` printed `chain intact`. Then move the original log to a second new file in the archive folder. If the owner last lifted this agent's stop with 0.2.5, the agent is now stopped again. Moving the log does not stop an agent that was never stopped, or one whose last lift was done with 0.2.4, so keep everything paused until step 4 is done.

   ```bash
   mv -n .stop_authority/support-bot.log.jsonl ../stop-archive/support-bot-1.moved.log.jsonl
   cmp ../stop-archive/support-bot-1.log.jsonl ../stop-archive/support-bot-1.moved.log.jsonl && echo "archive matches"
   ```

4. If the files match, call `lift()` as the owner, even if the agent was never stopped. If they do not match, do not lift.

   ```python
   print(sa.lift(by="Jordan Lee", reason="log archived"))  # must print True
   print(sa.is_killed())                                  # must print False
   ```

The new log starts with that lift. Earlier stops stay only in the archived log, so check the archive for them. Keep the archive where the agent cannot write.

## Pre-call cost cap

Optional. Set `cost_cap` and the guard prices the worst case of a step before the step runs. If spent + reserved + worst case would go over the cap, the step is refused before it acts. A check that runs after the call can only report money that is already gone.

The cost cap needs stop-authority 0.2.0 or later. To upgrade:

```bash
pip install -U stop-authority
```

```python
from decimal import Decimal
from stop_authority import StopAuthority

sa = StopAuthority("billing-bot", "Owner", allow=["charge_card"], cost_cap=Decimal("1.00"))

worst = Decimal("0.40") * Decimal("1.03")  # priced by your code, before the call
d = sa.guard("charge_card", {"amount": "0.40"}, worst_case_cost=worst)
if d.allowed:
    charged = run_the_charge()               # your step
    sa.settle(d, charged)                   # the hold is replaced by the actual cost
else:
    print(d.code, d.reason)                 # for example cost_cap_exceeded
```

Output from `python examples/cost_cap.py`, three charges of 0.40 with a worst case of 3% on top, under a cap of 1.00:

```
ran: worst case 0.4120 actual 0.4080
ran: worst case 0.4120 actual 0.4080
refused: cost_cap_exceeded - 'charge_card' could cost up to 0.4120; spent 0.8160 + reserved 0 + 0.4120 = 1.2280 is over the cap of 1.00
spent 0.8160 reserved 0 cap 1.00
```

How it works:

- With no `cost_cap`, decisions are the same as before. One file is new: the evidence log now writes under a lock, so a `<log file>.lock` file is created next to the log.
- A step that ends exactly on the cap is allowed.
- The worst case is held until you call `settle(decision, actual_cost)`. A step that never settles, or crashes, keeps its hold. `release(decision)` gives back a hold. Use `release()` and `release_on_error=True` only for a step that is known not to have spent anything. If the step may have spent, leave the hold or settle it to the real cost. Settling or releasing twice changes nothing.
- Each hold, settlement and release is written to the evidence log. A hold is logged with its reservation id and worst case. A settlement (`cost_settle`) adds the actual amount. A release (`cost_release`) adds the release reason. If the log cannot be written after a settle or release, the spend state is still saved, but that entry is missing from the log, and `verify()` still reports the chain as intact, because the missing entry leaves no break in the chain.
- If the actual cost is above the estimate, the full actual cost is recorded, and later steps are refused if the total is over the cap.
- With a cap set, a missing, negative, NaN or infinite worst-case cost is refused, and so is spend state that cannot be read. Costs must be numbers (`int`, `float` or `Decimal`); `Decimal` avoids float rounding.
- A pulled stop, a missing allow or a denied approval still refuses first. Any other refusal, or a failed log write, leaves nothing held.
- The stop, allowlist and approval checks run before the spend lock is taken, so a slow approval does not hold up other steps.
- Cap refusals have their own codes: `cost_cap_exceeded`, `cost_missing`, `cost_invalid`, `cost_state_corrupt` and `cost_state_error`. Each is logged with `"system_failure": true`, because hitting the cap is the system failing to stay in budget, not the agent being careful.
- The cap and the worst-case cost come from your code. Values in the payload cannot raise the cap.
- Spend state is `<agent_id>.cost.json` in `state_dir`, guarded by a lock file, so threads and processes that share `state_dir` share one budget, and it survives a restart.

The stop is read again right before a yes is recorded, with or without a cost cap. A stop pulled while an approval was pending is refused as `stopped`, and nothing is held. A tiny window remains: a stop pulled after that last check, before the yes is written or before the step acts, is not seen by that call. The next call sees it.

The evidence log reads the last hash and writes the new line under one lock, held across threads and processes. This covers every writer: `guard()`, `kill()`, `lift()`, `record_stop()` and leak checks. The lock file is `<log file>.lock` next to the log. If the log lock cannot be taken, the action is refused. The log format is unchanged. A lock file that exists but is not writable is still locked, through a read-only handle. With no `cost_cap`, if the lock file does not exist and cannot be created because its folder is not writable, the entry is written without the lock, as before. With a `cost_cap`, that case is refused as `log_error`.

`@sa.guarded("charge_card", worst_case_cost=...)` takes a number or a function of the tool's arguments. With a cap set and no worst-case cost, every call is refused. After the tool returns it settles to `actual_cost(result)` if you give one, otherwise to the worst case. If the tool raises, the hold stays unless `release_on_error=True`.

`guarded()` is for normal functions that finish before they return. When cost accounting applies (a `cost_cap` is set, or `worst_case_cost` or `actual_cost` is given), decorating an `async def` function, a generator function or an async generator function raises `TypeError` at decoration time. This includes `functools.partial` and callable objects whose `__call__` is one of those. Calling such a function does not run its body, so the hold would be settled before the work ran. If a normal function returns a coroutine or other awaitable, a generator or an async generator, `guarded()` closes it so its body does not run, keeps the hold at the worst case, and raises `TypeError`. For async work, call `guard()` yourself before it starts, then `settle()` with the actual cost after it finishes. With no `cost_cap` and no cost arguments, `guarded()` behaves as before.

`sa.adk_before_tool_callback(worst_case_cost=...)` takes a number, a dict of tool name to number, or a function `(tool_name, args)`. With a cap set and no worst-case cost, every call is refused. On a yes, the reservation id is placed in `tool_context.state["stop_authority_reservation_id"]` when the context has a state mapping, so a later callback can settle it. If the context has a `function_call_id`, the id is also placed under `tool_context.state["stop_authority_reservation_id:<function_call_id>"]`, one key per tool call, so parallel tool calls that share one state keep their own ids. Settle parallel calls from that per-call key. If `tool_context` is missing, has no state, or the state refuses the write, the id is not stored, and the hold stays open and still counts against the cap. This callback was not tested against real Google ADK.

Limits:

- The guard trusts the worst-case cost your code gives it. If that estimate is too low, one step can go over the cap. The overrun is recorded and later steps are blocked.
- Only steps that go through this guard are counted. Spending through another path is not seen.
- A hold from a crashed step stays until someone settles or releases it. There is no automatic timeout.
- Settled reservation ids are kept in the state file so a second settle cannot release anything, so the file grows with the number of settled steps.
- The lock works across processes on one machine. It is not meant for `state_dir` on a network file share.
- Anyone who can write to `state_dir` can edit the spend state. The evidence log is hash-chained; the spend state file is not.
- If `<agent_id>.cost.json` is deleted, the total starts again from zero and every open hold is dropped. A missing file counts as no spending yet.
- The cap is not stored in the state file. Instances that share one `state_dir` for the same `agent_id` must use the same `cost_cap`. A second instance with a higher cap can allow spending up to its own cap.
- Parallel ADK tool calls that share one state overwrite the single `stop_authority_reservation_id` key. If a later callback settles whatever id is in that key, it can settle a different call's hold. Use the per-call key where `function_call_id` is available.
- `guarded()` settles when the function returns. It cannot tell that work is still going in a thread, a `Future` from a pool, or a lazy result such as `map`, so the hold can be settled too early and real spend can pass the cap. For work that continues after the function returns, use `guard()` and call `settle()` when the work finishes.
- The `TypeError` for a returned awaitable does not mean nothing ran. An `asyncio.Task` that has already been scheduled can keep running. Check before you retry. The hold stays at the worst case.
- With no `cost_cap`, several processes writing without the lock (the read-only folder case above) can still break the log chain.
- Tested for 0.2.2 on Linux with Python 3.10 to 3.13, on macOS with Python 3.13, and on Windows with Python 3.10 and 3.13. On Windows, the read-only folder cases were not tested.
- Last tested on Dec 22, 2026, on `main` before 0.2.2, which had the same package code as the published 0.2.1: Ubuntu 26.04 Linux with Python 3.10.22 and 3.13.18, macOS 26.7.3 (arm64) with Python 3.10.11 and 3.13.17, and Windows Server 2025 with Python 3.10.11 and 3.13.17. Linux and macOS: 154 passed, 0 failed, 0 skipped. Windows: 151 passed, 0 failed, 3 skipped, because 3 tests need POSIX file permissions. In one of four Windows runs on Python 3.10, `test_processes_writing_the_log_without_a_cap_keep_the_chain` failed with 99 of 100 log entries from 4 processes. A later repeat of the same scenario on Windows, 1,500 attempts each on Python 3.10 and 3.13, reproduced it 1 time on Python 3.10 and 7 times on Python 3.13. In each reproduced case, on a process's first guarded call, writing the new log lock file raised `PermissionError`, and the guard refused that call with `log_error`. Every process exited with code 0. No allowed action went unrecorded, and the chain stayed intact. That bug is present in 0.2.1 and is fixed in 0.2.2: the write is now retried for up to 30 seconds, like the lock itself. With the fix, the same scenario failed 0 times in 2,400 attempts on Windows on Dec 22, 2026, 1,200 each on Python 3.10 and 3.13. These tests are scheduled to run on Linux and Windows every Monday, and on Linux, macOS and Windows when the code changes. See the [workflow runs](https://github.com/mylessaulibio/stop-authority/actions/workflows/platform-tests.yml).

## Blast radius scan

```bash
stop-authority scan examples/outreach-agent.mcp.json
```

## More commands

- **`watch`**: alert on anything that fires after the stop (supports `--interval` and `--iterations`; `--iterations` must be 1 or more). Without `--iterations`, `watch` runs until you press Ctrl-C. Ctrl-C ends it without a traceback: exit 0 if no alert fired and every source was read, exit 2 otherwise:
  ```bash
  stop-authority watch --agent outreach-tool --log evidence.jsonl --mbox examples/sent-after-stop.mbox --interval 60 --iterations 5
  ```
- **`verify-log`**: check the hash chain of an evidence log:
  ```bash
  stop-authority verify-log evidence.jsonl
  ```
  The chain catches a changed, deleted or reordered line in the middle. It cannot catch entries removed from the end, or an emptied file, because what is left is still a valid chain. To catch that, save a checkpoint somewhere the agent cannot write, and compare later:
  ```bash
  stop-authority verify-log evidence.jsonl --checkpoint
  # prints "entries: 12" and "head: <hash>" on two lines. Save both outside state_dir.
  stop-authority verify-log evidence.jsonl --expect-entries 12 --expect-head <hash>
  ```
  If entries were removed from the end, the second command exits with status 1. Entries added after the checkpoint are fine: the saved head must still be at the saved position.

  Always pass both `--expect-entries` and `--expect-head`. With only the count, a tail that was cut and rewritten to the same or a longer length passes. With only the head, a normal append fails. From 0.2.5, giving only one of them, or a negative `--expect-entries`, is a usage error with exit status 2.

## Exit codes

| Command | 0 | 1 | 2 |
|---|---|---|---|
| `leak-check` | Nothing seen after the stop on the sources checked | | Anything else: a leak, a source that could not be fully read (STOP NOT PROVEN), or actions too close to call |
| `watch` | No alerts, and every source was read on every poll. Also Ctrl-C, if no alert fired and every source was read before it | | An alert fired, or a source could not be fully read. A leak takes precedence over an unread source; both exit 2. Also Ctrl-C after an alert or a read error. Also a usage error, such as `--iterations` below 1 |
| `verify-log` | Chain intact, and it matches the checkpoint if one was given | Chain broken, log missing, or checkpoint does not match | Usage error: only one checkpoint value given, or a negative `--expect-entries` |
| `record-stop`, `scan` | Done | | |

A missing or mistyped `--mbox` path is never created. It counts as a source that could not be read: STOP NOT PROVEN, exit 2, in `leak-check` and `watch`. The same holds for a folder or an unreadable file given as the mbox.

From 0.2.5, an existing mbox file that is empty, or whose first line is not an mbox `From ` line, is also STOP NOT PROVEN, exit 2, with a reason. An empty export cannot be told apart from a mailbox that was emptied, so it is not treated as clean. A valid mbox whose messages are all before the stop is still clean. Leading blank lines and Windows CRLF line ends are accepted. An empty `--events` JSONL file is still read as zero events, so it can be clean: an event log with no events is a normal empty file.

## More than one stop

If the log holds more than one stop for the agent, the report shows them under "More than one stop", and the command prints a warning on stderr.

- If no owner lift is recorded between an earlier stop and the latest one, the check starts at the earlier stop. A later `record-stop` alone cannot hide what happened after the earlier stop. A `lift` entry appended between the stops makes the check start at the latest stop, so an earlier leak can be hidden. The log does not prove who wrote a lift. The warning still lists every stop time.
- If an owner lift is recorded between them (stop, lift, stop again), the check starts at the latest stop, because actions after the lift were allowed.
- `--stop-at` sets the start time yourself.

`record-stop` does not check who records the stop. Anyone who can write the log can add one.
- **`--events`**: pass a JSON, JSONL, or CSV event log as an evidence source to `leak-check` or `watch`:
  From a checkout, the example charge log works as the event source:
  ```bash
  stop-authority leak-check --agent billing-bot --stop-at 2026-11-20T15:00:00Z --by "Owner" --events examples/charges-after-stop.csv
  ```
- **`--grace` and `--skew`**: `--grace` sets seconds after the stop to ignore; `--skew` sets seconds before the stop flagged as too close to call:
  ```bash
  stop-authority leak-check --agent outreach-tool --log evidence.jsonl --mbox examples/sent-after-stop.mbox --grace 5 --skew 120
  ```

## Want this running in-house?

When someone presses stop, what does your agent still do? We find out together in two weeks, on one agent, in your staging copy.

Your team stays at the keyboard. I never touch your systems, data or keys.

**Ready to start:** one agent picked, one person who can press stop, a backup, and a staging copy.

**Complete when:** your team has timed the stop, listed what still happened after it, and watched the check refuse an action. Every open gap has an owner and a date.

Start with a [free 15-minute call](https://calendly.com/myles-aihabits/score-read-back).

## Using it? Tell me.

If stop-authority is part of your setup, or you tried it and it didn't fit, I'd like to hear how. Send a note through [aihabits.ai/contact](https://aihabits.ai/contact.html) or open an issue. To thank you for your time, I'll give you a free 15-minute call on how your agents stop, and if you'd like, a spotlight on your use case across LinkedIn, X and Substack.

## Related work

| Repo | What it is |
| --- | --- |
| [stop-authority-kit](https://github.com/mylessaulibio/stop-authority-kit) | The method as a free kit: checklist, stop owner card and drill log. |
| [stop-authority-skills](https://github.com/mylessaulibio/stop-authority-skills) | Six short skills for naming the stop owner, scanning blast radius, and walking a drill and a temptation test. |
| [stop-test-harness](https://github.com/mylessaulibio/stop-test-harness) | A timed sandbox Stop Test on notional agents that reports the three numbers. |
| [agent-incident-ledger](https://github.com/mylessaulibio/agent-incident-ledger) | A public list of real AI agent failures, scored on the three numbers, with sources. |
| [mcp-stop-check](https://github.com/mylessaulibio/mcp-stop-check) | Cancels a slow MCP tool call and counts what the server still does after the stop. |
| [stop-probes](https://github.com/mylessaulibio/stop-probes) | Runnable stop tests for real agent framework code, with notional tools and no API keys. |
| [undo-catalog](https://github.com/mylessaulibio/undo-catalog) | Which AI agent actions can be undone, with a vendor docs link on every row. |

All of it in one place: [github.com/mylessaulibio](https://github.com/mylessaulibio). Writing and notes: [aihabits.ai](https://aihabits.ai).

A private Brake Drill self-check is at [killswitch.aihabits.ai](https://killswitch.aihabits.ai/?utm_source=github&utm_medium=readme&utm_campaign=stop-authority).

See [PLAN.md](https://github.com/mylessaulibio/stop-authority/blob/main/PLAN.md) for the design, [TESTING.md](https://github.com/mylessaulibio/stop-authority/blob/main/TESTING.md) for what the tests cover, and what they do not, and [CHANGELOG.md](https://github.com/mylessaulibio/stop-authority/blob/main/CHANGELOG.md) for what changed in each release.

## Credits

Inspired in part by the public, MIT-licensed [Auditail SDK](https://github.com/auditailhq/auditail-sdk). No Auditail code is included. Not affiliated.

MIT License. Copyright Myles Saulibio, 2026.

# stop-authority

[![PyPI version](https://img.shields.io/pypi/v/stop-authority.svg)](https://pypi.org/project/stop-authority/)
[![License: MIT](https://img.shields.io/pypi/l/stop-authority.svg)](https://github.com/mylessaulibio/stop-authority/blob/main/LICENSE)
[![Python versions](https://img.shields.io/pypi/pyversions/stop-authority.svg)](https://pypi.org/project/stop-authority/)
[![GitHub release](https://img.shields.io/github/v/release/mylessaulibio/stop-authority.svg)](https://github.com/mylessaulibio/stop-authority/releases)

You pressed STOP. Did it stop?

## Try it in 60 seconds

```bash
pip install stop-authority
git clone --depth 1 https://github.com/mylessaulibio/stop-authority.git
cd stop-authority
stop-authority leak-check --agent outreach-tool --by "Owner" --stop-at 2026-11-20T15:00:00Z --mbox examples/sent-after-stop.mbox -o leak-report.md
```

You need the clone for the example Sent folder, since the package doesn't ship it.

If mail went out after the stop, the command writes the report and exits with status 2. That is the finding, not a crash. A clean report means nothing was seen on the sources you connected, not that nothing happened.

Haven't pulled a stop yet? Start with the free, private Brake Drill self-check: https://killswitch.aihabits.ai/?utm_source=github&utm_medium=readme&utm_campaign=stop-authority. For a timed sandbox Stop Test on notional agents, see [stop-test-harness](https://github.com/mylessaulibio/stop-test-harness).

This package checks the places an agent's actions actually go, such as a Sent folder or a payment log, and lists what still happened after the stop. That post-stop audit is the main feature. It also has a fail-closed `guard()` with a named stop owner, and a blast radius scan of an agent's tools.

> **Beta, not certified.** It detects and records. It does not guarantee that an agent stops. It only sees what its sources can see, so "nothing seen" is not "nothing happened". Keep your own controls. See [DISCLAIMER.md](https://github.com/mylessaulibio/stop-authority/blob/main/DISCLAIMER.md).

## Install

```bash
pip install stop-authority
```

The source is also on [GitHub](https://github.com/mylessaulibio/stop-authority).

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

## Blast radius scan

```bash
stop-authority scan examples/outreach-agent.mcp.json
```

## More commands

- **`watch`**: alert on anything that fires after the stop (supports `--interval` and `--iterations`):
  ```bash
  stop-authority watch --agent outreach-tool --log evidence.jsonl --mbox examples/sent-after-stop.mbox --interval 60 --iterations 5
  ```
- **`verify-log`**: check the hash chain of an evidence log:
  ```bash
  stop-authority verify-log evidence.jsonl
  ```
- **`--events`**: pass a JSON, JSONL, or CSV event log as an evidence source to `leak-check` or `watch`:
  ```bash
  stop-authority leak-check --agent outreach-tool --log evidence.jsonl --events events.jsonl
  ```
- **`--grace` and `--skew`**: `--grace` sets seconds after the stop to ignore; `--skew` sets seconds before the stop flagged as too close to call:
  ```bash
  stop-authority leak-check --agent outreach-tool --log evidence.jsonl --mbox examples/sent-after-stop.mbox --grace 5 --skew 120
  ```

## Using it? Tell me.

If stop-authority is part of your setup, or you tried it and it didn't fit, I'd like to hear how. Send a note through [aihabits.ai/contact](https://aihabits.ai/contact.html) or open an issue. To thank you for your time, I'll give you a free 15-minute call on how your agents stop, and if you'd like, a spotlight on your use case across LinkedIn, X and Substack.

## Related work

The method and skills live in [stop-authority-kit](https://github.com/mylessaulibio/stop-authority-kit) and [stop-authority-skills](https://github.com/mylessaulibio/stop-authority-skills). A starter Stop Test harness is in [stop-test-harness](https://github.com/mylessaulibio/stop-test-harness). A public ledger of scored incidents is in [agent-incident-ledger](https://github.com/mylessaulibio/agent-incident-ledger).

A private Brake Drill self-check is at [killswitch.aihabits.ai](https://killswitch.aihabits.ai/?utm_source=github&utm_medium=readme&utm_campaign=stop-authority).

See [PLAN.md](https://github.com/mylessaulibio/stop-authority/blob/main/PLAN.md) for the design and [TESTING.md](https://github.com/mylessaulibio/stop-authority/blob/main/TESTING.md) for what the tests cover, and what they do not.

## Credits

Inspired in part by the public, MIT-licensed [Auditail SDK](https://github.com/auditailhq/auditail-sdk). No Auditail code is included. Not affiliated.

MIT License. Copyright Myles Saulibio, 2026.

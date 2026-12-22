# Changelog

## Unreleased

- Optional pre-call cost cap for `guard()`: set `cost_cap`, pass `worst_case_cost` before each step, and `settle()` it to the actual cost after. A step is refused before it runs if spent + reserved + worst case would go over the cap. Cap refusals have their own codes and are logged as a system failure. Spend state is shared safely across threads and processes and survives a restart. On GitHub `main` only, not in the PyPI 0.1.0 release.
- New tests for the cost cap, including thread and process concurrency and a crash before settling.
- New example `examples/cost_cap.py`.
- Fix: the evidence log could break its hash chain when several processes wrote to it at once, and could lose a line. Reading the last hash and writing now happen under one lock across threads and processes, for every writer. The log format is unchanged. If the log lock cannot be taken, the action is refused.
- Fix: a stop pulled while an approval was pending was missed, and the action could still be allowed. The stop is now read again right before a yes is recorded, with or without a cost cap, and the call is refused as `stopped`. A tiny window after that last check remains.
- The stop, allowlist and approval checks now run before the spend lock is taken, so a slow approval does not hold up other steps under a cost cap.
- Releases are now logged as `cost_release` entries with the reservation id, the worst case and the release reason. Settlements were already logged as `cost_settle` entries with the reservation id, the worst case and the actual amount.

- You can now run the command line with `python -m stop_authority`, the same as the `stop-authority` script. Handy when the script is not on your PATH.
- New test for `python -m stop_authority --help`.

## 0.1.0 (7 December 2026)

First PyPI release of stop-authority.

- Install: `pip install stop-authority`
- Package: https://pypi.org/project/stop-authority/0.1.0/

Beta, not certified. It detects and records. It does not guarantee that an agent stops.

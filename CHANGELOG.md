# Changelog

## Unreleased

- Optional pre-call cost cap for `guard()`: set `cost_cap`, pass `worst_case_cost` before each step, and `settle()` it to the actual cost after. A step is refused before it runs if spent + reserved + worst case would go over the cap. Cap refusals have their own codes and are logged as a system failure. Spend state is shared safely across threads and processes and survives a restart. On GitHub `main` only, not in the PyPI 0.1.0 release.
- New tests for the cost cap, including thread and process concurrency and a crash before settling.
- New example `examples/cost_cap.py`.

- You can now run the command line with `python -m stop_authority`, the same as the `stop-authority` script. Handy when the script is not on your PATH.
- New test for `python -m stop_authority --help`.

## 0.1.0 (7 December 2026)

First PyPI release of stop-authority.

- Install: `pip install stop-authority`
- Package: https://pypi.org/project/stop-authority/0.1.0/

Beta, not certified. It detects and records. It does not guarantee that an agent stops.

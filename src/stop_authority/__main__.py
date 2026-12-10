"""Run the command line with `python -m stop_authority`.

Same commands as the `stop-authority` script. Handy when the script is not on your PATH.
"""
from .cli import main

raise SystemExit(main())

"""stop-authority: who can stop your AI agent, and did it actually stop?

Local and open source. Three parts:
  leak   - post-stop audit: what still happened after the stop (headline)
  guard  - fail-closed gate outside the model, with a named stop owner
  blast  - blast radius scan of an agent's tools
  log    - hash-chained local evidence
"""
from .guard import StopAuthority, Decision, Stopped
from .costcap import CostStateCorrupt
from .log import EvidenceLog, verify
from .leak import (StopEvent, OutsideEvent, record_stop, load_stop, leak_check, watch,
                   ImapSentAdapter, MboxAdapter, EventLogAdapter)
from .blast import scan_mcp, scan_functions, load_and_scan

__version__ = "0.2.0"
__all__ = ["StopAuthority", "Decision", "Stopped", "CostStateCorrupt", "EvidenceLog", "verify", "StopEvent", "OutsideEvent",
           "record_stop", "load_stop", "leak_check", "watch", "ImapSentAdapter", "MboxAdapter",
           "EventLogAdapter", "scan_mcp", "scan_functions", "load_and_scan"]

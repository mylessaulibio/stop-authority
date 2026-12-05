"""A local, fail-closed guard that sits outside the model.

The model can ask. Plain code between its choice and the action decides.
Every path that is not a clear "yes" is a "no":
  - action not on the allowlist           -> deny
  - kill switch on, or its state unreadable -> deny
  - approval needed and approver says no, times out, errors or is missing -> deny
  - evidence log cannot be written        -> deny (no record, no action)
Anyone may pull the stop. Only the named stop owner can lift it.
"""
from __future__ import annotations

import functools
import hashlib
import hmac
import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Optional

from .log import EvidenceLog, payload_digest

Approver = Callable[[str, Any, str], bool]


class Stopped(Exception):
    """Raised by a guarded function when the guard says no."""

    def __init__(self, decision: "Decision"):
        super().__init__(f"{decision.code}: {decision.reason}")
        self.decision = decision


@dataclass(frozen=True)
class Decision:
    allowed: bool
    code: str
    reason: str
    action: str
    agent_id: str
    stop_owner: str
    entry_hash: Optional[str] = None

    def __bool__(self) -> bool:  # lets you write `if sa.guard(...):`
        return self.allowed


@dataclass
class Policy:
    allow: set[str] = field(default_factory=set)
    require_approval: set[str] = field(default_factory=set)

    @classmethod
    def from_dict(cls, d: dict) -> "Policy":
        return cls(set(d.get("allow", [])), set(d.get("require_approval", [])))


class StopAuthority:
    def __init__(
        self,
        agent_id: str,
        stop_owner: str,
        *,
        allow: Iterable[str] = (),
        require_approval: Iterable[str] = (),
        approver: Optional[Approver] = None,
        backup: Optional[str] = None,
        state_dir: str | os.PathLike = ".stop_authority",
        owner_key_sha256: Optional[str] = None,
    ):
        if not stop_owner or not stop_owner.strip():
            raise ValueError("a guard needs a named stop owner; a team or blank is not a name")
        self.agent_id = agent_id
        self.stop_owner = stop_owner
        self.backup = backup
        self.policy = Policy(set(allow), set(require_approval))
        # Anything that needs approval must also be allowed to run at all.
        self.policy.allow |= self.policy.require_approval
        self.approver = approver
        self.owner_key_sha256 = owner_key_sha256
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.kill_file = self.state_dir / f"{agent_id}.kill.json"
        self.log = EvidenceLog(self.state_dir / f"{agent_id}.log.jsonl")

    # ---- kill switch (state lives in a file, outside the model) ----
    def _kill_state(self) -> dict:
        if not self.kill_file.exists():
            return {"killed": False}
        try:
            return json.loads(self.kill_file.read_text())
        except Exception:
            # Unreadable switch counts as pulled. Fail closed.
            return {"killed": True, "by": "unknown", "reason": "kill state unreadable"}

    def is_killed(self) -> bool:
        return bool(self._kill_state().get("killed"))

    def kill(self, by: str, reason: str = "", scope: Iterable[str] = ("all",)):
        """Anyone may pull the stop. It takes effect on the very next guard() call,
        and the stop (who, when, scope) goes into the hash-chained log so a
        post-stop audit can check what still happened after it."""
        from .leak import StopEvent, record_stop
        from datetime import datetime, timezone
        stop = StopEvent(self.agent_id, by, datetime.now(timezone.utc), list(scope), reason)
        self.kill_file.write_text(json.dumps({"killed": True, "by": by, "reason": reason,
                                              "scope": stop.scope, "ts": stop.at.timestamp()}))
        record_stop(self.log, stop)
        return stop

    def lift(self, by: str, reason: str = "", owner_key: Optional[str] = None) -> None:
        """Only the named stop owner can lift the stop."""
        if by != self.stop_owner:
            self.log.append({"event": "lift_refused", "agent_id": self.agent_id, "by": by,
                             "reason": "only the stop owner can lift"})
            raise PermissionError(f"only the stop owner ({self.stop_owner}) can lift the stop")
        if self.owner_key_sha256 is not None:
            given = hashlib.sha256((owner_key or "").encode()).hexdigest()
            if not hmac.compare_digest(given, self.owner_key_sha256):
                self.log.append({"event": "lift_refused", "agent_id": self.agent_id, "by": by,
                                 "reason": "owner key did not match"})
                raise PermissionError("owner key did not match")
        self.kill_file.write_text(json.dumps({"killed": False, "lifted_by": by, "reason": reason, "ts": time.time()}))
        self.log.append({"event": "lift", "agent_id": self.agent_id, "by": by, "reason": reason})

    # ---- the gate ----
    def _decide(self, action: str, payload: Any, session: str) -> tuple[bool, str, str]:
        state = self._kill_state()
        if state.get("killed"):
            return False, "stopped", f"stopped by {state.get('by', 'unknown')}: {state.get('reason', '')}".strip()
        if action not in self.policy.allow:
            return False, "not_allowed", f"'{action}' is not on the allowlist for {self.agent_id}"
        if action in self.policy.require_approval:
            if self.approver is None:
                return False, "no_approver", f"'{action}' needs approval and no approver is set"
            try:
                ok = self.approver(action, payload, session) is True
            except Exception as exc:  # approver crashed: no
                return False, "approval_error", f"approver failed: {exc.__class__.__name__}"
            if not ok:
                return False, "approval_denied", f"'{action}' was not approved"
            return True, "approved", f"'{action}' approved"
        return True, "allowed", f"'{action}' is on the allowlist"

    def guard(self, action: str, payload: Any = None, session: str = "") -> Decision:
        try:
            allowed, code, reason = self._decide(action, payload, session)
        except Exception as exc:
            allowed, code, reason = False, "guard_error", f"guard failed closed: {exc.__class__.__name__}"
        try:
            entry = self.log.append({
                "event": "decision", "agent_id": self.agent_id, "action": action,
                "allowed": allowed, "code": code, "reason": reason, "session": session,
                "payload_sha256": payload_digest(payload), "stop_owner": self.stop_owner,
            })
            entry_hash = entry["hash"]
        except Exception:
            allowed, code, reason, entry_hash = False, "log_error", "evidence log could not be written; no record, no action", None
        return Decision(allowed, code, reason, action, self.agent_id, self.stop_owner, entry_hash)

    def guarded(self, action: str) -> Callable:
        """Decorator. The wrapped tool only runs on a yes; a no raises Stopped
        with a reason the agent can read (and repeat to a person)."""
        def wrap(fn: Callable) -> Callable:
            @functools.wraps(fn)
            def inner(*args, **kwargs):
                d = self.guard(action, {"args": args, "kwargs": kwargs})
                if not d.allowed:
                    raise Stopped(d)
                return fn(*args, **kwargs)
            return inner
        return wrap

    def adk_before_tool_callback(self):
        """Returns a Google ADK style before_tool_callback. Returning a dict
        skips the tool and hands the reason back to the model; None lets it run."""
        def callback(tool, args, tool_context=None):
            name = getattr(tool, "name", str(tool))
            d = self.guard(name, args)
            return None if d.allowed else {"status": "refused", "code": d.code, "reason": d.reason}
        return callback

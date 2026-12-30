"""Pre-call cost cap: price the worst case before the step runs.

With a cap set, a step must say its worst-case cost up front. The guard
refuses it before it runs if spent + reserved + worst case would go over
the cap. The worst case is held (reserved) until the caller settles the
step with its actual cost. A step that never settles, or crashes, keeps
its hold, so an unknown outcome counts against the cap.

Spend state lives in a file in state_dir, guarded by a lock file, so
threads and processes that share state_dir see one budget, and it
survives a restart. Standard library only. Locking uses msvcrt on
Windows and fcntl elsewhere.
"""
from __future__ import annotations

import json
import math
import os
import threading
import time
import uuid
from contextlib import contextmanager
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Optional

import contextlib
from .locks import file_lock, win_retry_replace

STATE_VERSION = 1


class CostStateCorrupt(Exception):
    """The spend state file exists but cannot be trusted."""


def to_amount(value: Any) -> Optional[Decimal]:
    """A finite, non-negative Decimal, or None if the value is not a usable cost.
    Bools, None, strings, NaN, infinities and negatives are not usable."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, Decimal):
        d = value
    elif isinstance(value, int):
        d = Decimal(value)
    elif isinstance(value, float):
        if not math.isfinite(value):
            return None
        d = Decimal(repr(value))
    else:
        return None
    if not d.is_finite() or d < 0:
        return None
    return d


def fmt(d: Optional[Decimal]) -> Optional[str]:
    return None if d is None else format(d, "f")


class CostLedger:
    def __init__(self, state_dir: str | os.PathLike, agent_id: str):
        self.dir = Path(state_dir)
        self.path = self.dir / f"{agent_id}.cost.json"
        self.lock_path = self.dir / f"{agent_id}.cost.lock"
        self._key = str(self.lock_path.resolve())

    @contextmanager
    def locked(self):
        """Exclusive across threads (re-entrant) and processes (file lock)."""
        with file_lock(self.lock_path, "the cost state", create_dir=True):
            yield

    # ---- state (call only while locked) ----
    def load(self) -> dict:
        if not self.path.exists():
            return {"spent": Decimal(0), "reservations": {}, "closed": {}}
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict) or raw.get("version") != STATE_VERSION:
                raise ValueError("bad shape")
            spent = Decimal(raw["spent"])
            if not spent.is_finite() or spent < 0:
                raise ValueError("bad spent")
            reservations = {}
            for rid, r in raw["reservations"].items():
                w = Decimal(r["worst_case"])
                if not isinstance(rid, str) or not w.is_finite() or w < 0:
                    raise ValueError("bad reservation")
                reservations[rid] = {"worst_case": w, "action": str(r.get("action", "")),
                                     "ts": r.get("ts")}
            closed = {}
            for rid, c in raw.get("closed", {}).items():
                a = Decimal(c["actual"])
                if not isinstance(rid, str) or not a.is_finite() or a < 0:
                    raise ValueError("bad closed record")
                closed[rid] = {"actual": a, "action": str(c.get("action", ""))}
            return {"spent": spent, "reservations": reservations, "closed": closed}
        except (ValueError, KeyError, TypeError, AttributeError, InvalidOperation, OSError,
                UnicodeDecodeError) as exc:
            raise CostStateCorrupt(f"spend state unreadable: {exc.__class__.__name__}") from None

    def save(self, state: dict) -> None:
        data = {
            "version": STATE_VERSION,
            "spent": fmt(state["spent"]),
            "reservations": {rid: {"worst_case": fmt(r["worst_case"]), "action": r["action"], "ts": r["ts"]}
                             for rid, r in state["reservations"].items()},
            "closed": {rid: {"actual": fmt(c["actual"]), "action": c["action"]}
                       for rid, c in state["closed"].items()},
        }
        tmp = self.path.with_name(f"{self.path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
        try:
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(data, fh, sort_keys=True)
                fh.flush()
                os.fsync(fh.fileno())
            win_retry_replace(tmp, self.path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise

    @staticmethod
    def reserved(state: dict) -> Decimal:
        return sum((r["worst_case"] for r in state["reservations"].values()), Decimal(0))

    def reserve(self, state: dict, action: str, worst: Decimal) -> str:
        rid = uuid.uuid4().hex
        state["reservations"][rid] = {"worst_case": worst, "action": action, "ts": time.time()}
        return rid

    def release(self, rid: str) -> None:
        """Drop a hold that was never handed out (the decision was refused or not logged)."""
        with self.locked():
            state = self.load()
            if rid in state["reservations"]:
                del state["reservations"][rid]
                self.save(state)

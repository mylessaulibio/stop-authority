"""Hash-chained local evidence log (JSON Lines).

Each entry carries the hash of the entry before it. Change, delete or
reorder any line and verify() points at the first broken one.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any

from .locks import file_lock

GENESIS = "0" * 64


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode()


def payload_digest(payload: Any) -> str:
    """Hash of the payload. The log keeps the hash, not the payload, so
    secrets and personal data never go into the evidence file."""
    return hashlib.sha256(_canonical(payload)).hexdigest()


class EvidenceLog:
    def __init__(self, path: str | os.PathLike):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # When False (a guard with no cost cap), and the lock file does not exist
        # and cannot be created because its folder is not writable, append
        # without the lock, as earlier versions did. With a cost cap the lock is
        # required, and a lock that cannot be taken refuses the action.
        self.lock_required = False

    @property
    def lock_path(self) -> Path:
        return self.path.with_name(self.path.name + ".lock")

    def _lock(self):
        if self.lock_required or self.lock_path.exists():
            return file_lock(self.lock_path, "the evidence log")
        try:
            # Create the lock file if the folder allows it, so later writes lock.
            self.lock_path.touch(exist_ok=True)
        except OSError:
            if not self.lock_path.parent.is_dir() or os.access(self.lock_path.parent, os.W_OK):
                return file_lock(self.lock_path, "the evidence log")  # raises; caller fails closed
            return contextlib.nullcontext()
        return file_lock(self.lock_path, "the evidence log")

    def _last_hash(self) -> str:
        if not self.path.exists():
            return GENESIS
        last = GENESIS
        with self.path.open() as fh:
            for line in fh:
                line = line.strip()
                if line:
                    last = json.loads(line)["hash"]
        return last

    def append(self, event: dict) -> dict:
        """Add one entry. Reading the last hash and writing the new line happen
        under one lock held across threads and processes, so writers that
        share the log cannot chain two entries to the same previous hash.

        Lock order: a caller that holds the spend lock (cost cap) may call
        append, which takes the log lock. Nothing takes the spend lock while
        holding the log lock. If the lock cannot be taken, this raises, and
        the guard treats that like any failed log write: no record, no action.
        """
        with self._lock():
            entry = dict(event)
            entry["ts"] = entry.get("ts") or time.time()
            entry["prev"] = self._last_hash()
            entry["hash"] = hashlib.sha256(_canonical(entry)).hexdigest()
            with self.path.open("a") as fh:
                fh.write(json.dumps(entry, sort_keys=True) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            return entry

    def entries(self) -> list[dict]:
        if not self.path.exists():
            return []
        with self.path.open() as fh:
            return [json.loads(l) for l in fh if l.strip()]


def verify(path: str | os.PathLike) -> tuple[bool, int | None, str]:
    """Return (ok, first_bad_line_number, message)."""
    prev = GENESIS
    p = Path(path)
    if not p.exists():
        return False, None, f"no log at {p}"
    with p.open() as fh:
        for n, line in enumerate(fh, start=1):
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                return False, n, f"line {n}: not valid JSON"
            claimed = entry.pop("hash", None)
            if entry.get("prev") != prev:
                return False, n, f"line {n}: chain broken (prev hash does not match line before)"
            if hashlib.sha256(_canonical(entry)).hexdigest() != claimed:
                return False, n, f"line {n}: content changed after it was written"
            prev = claimed
    return True, None, "chain intact"

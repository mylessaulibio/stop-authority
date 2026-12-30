"""Hash-chained local evidence log (JSON Lines).

Each entry carries the hash of the entry before it. Change, delete or
reorder any line and verify() points at the first broken one.

Limit: removing entries from the end, or emptying the file, leaves a chain
that is still intact. To catch that, keep the entry count and head hash
somewhere the writer of the log cannot change, and pass them to verify().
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
        try:
            with self.path.open("rb") as fh:
                fh.seek(0, os.SEEK_END)
                pos = fh.tell()
                if pos == 0:
                    return GENESIS
                buf = b""
                while pos > 0:
                    step = min(4096, pos)
                    pos -= step
                    fh.seek(pos)
                    buf = fh.read(step) + buf
                    lines = [ln.strip() for ln in buf.splitlines() if ln.strip()]
                    if len(lines) >= 2 or (pos == 0 and lines):
                        return json.loads(lines[-1].decode("utf-8"))["hash"]
                return GENESIS
        except OSError:
            last = GENESIS
            with self.path.open(encoding="utf-8") as fh:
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
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, sort_keys=True) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            return entry

    def entries(self) -> list[dict]:
        if not self.path.exists():
            return []
        with self.path.open(encoding="utf-8") as fh:
            return [json.loads(l) for l in fh if l.strip()]


def checkpoint(path: str | os.PathLike) -> tuple[int, str]:
    """Return (entry count, head hash) of the log. The head hash is the hash
    of the last entry, or 64 zeros for an empty log. Save both outside the
    reach of whoever can write the log, then pass them back to verify() to
    detect entries removed from the end."""
    count, head = 0, GENESIS
    p = Path(path)
    if not p.exists():
        return 0, GENESIS
    with p.open(encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                count += 1
                head = json.loads(line)["hash"]
    return count, head


def verify(path: str | os.PathLike, expect_entries: int | None = None,
           expect_head: str | None = None) -> tuple[bool, int | None, str]:
    """Return (ok, first_bad_line_number, message).

    With a checkpoint saved earlier, pass both expect_entries and
    expect_head. A log that is intact but shorter than the checkpoint, or
    different at the checkpoint position, then fails. Passing only one of
    them, or a negative expect_entries, raises ValueError: the count alone
    passes a rewritten tail of the same or longer length, and the head
    alone fails after a normal append. Without a checkpoint, entries
    removed from the end are not detected."""
    if (expect_entries is None) != (expect_head is None):
        raise ValueError("a checkpoint needs both expect_entries and expect_head")
    if expect_entries is not None and (isinstance(expect_entries, bool) or not isinstance(expect_entries, int)
                                       or expect_entries < 0):
        raise ValueError("checkpoint entry count must be a whole number, 0 or more")
    prev = GENESIS
    p = Path(path)
    if not p.exists():
        return False, None, f"no log at {p}"
    with p.open(encoding="utf-8") as fh:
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
    if expect_entries is not None or expect_head is not None:
        entries = [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]
        count = len(entries)
        if expect_entries is not None and count < expect_entries:
            n = expect_entries - count
            return False, None, (f"chain intact, but {n} entr{'y' if n == 1 else 'ies'} removed from the end"
                                 f" ({count} now, {expect_entries} at the checkpoint)")
        if expect_head is not None:
            # Compare the entry that was the head at the checkpoint. If only the
            # head is given, compare the current last entry.
            pos = expect_entries if expect_entries is not None else count
            head = entries[pos - 1]["hash"] if pos > 0 else GENESIS
            if head != expect_head:
                return False, None, "chain intact, but the head hash does not match the checkpoint"
    return True, None, "chain intact"

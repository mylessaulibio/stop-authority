"""A lock that is exclusive across threads and across processes.

Used by the spend state (cost cap) and by the evidence log. A thread lock
serializes threads in one process, because an OS file lock is held per
process. A lock file serializes processes. Standard library only: fcntl
on POSIX, msvcrt on Windows.
"""
from __future__ import annotations

import os
import threading
import time
from contextlib import contextmanager
from pathlib import Path

if os.name == "nt":  # pragma: no cover - Windows path, not run in tests
    import msvcrt
else:
    import fcntl

LOCK_TIMEOUT_S = 30.0

_registry_guard = threading.Lock()
_thread_locks: dict[str, threading.RLock] = {}
_held = threading.local()


def thread_lock(key: str) -> threading.RLock:
    with _registry_guard:
        lock = _thread_locks.get(key)
        if lock is None:
            lock = _thread_locks[key] = threading.RLock()
        return lock


def lock_file(fh, what: str = "the lock file", timeout: float = LOCK_TIMEOUT_S) -> None:
    deadline = time.monotonic() + timeout
    while True:
        try:
            if os.name == "nt":  # pragma: no cover
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except OSError:
            if time.monotonic() > deadline:
                raise TimeoutError(f"could not lock {what} in time")
            time.sleep(0.005)


def unlock_file(fh) -> None:
    if os.name == "nt":  # pragma: no cover
        fh.seek(0)
        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
    else:
        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


@contextmanager
def file_lock(lock_path: str | os.PathLike, what: str = "the lock file", create_dir: bool = False):
    """Hold an exclusive lock on lock_path. Re-entrant within one thread.

    The parent folder is not created unless create_dir is True, so a lock
    next to a file whose folder is missing fails, as writing that file would.
    """
    lock_path = Path(lock_path)
    key = str(lock_path.resolve())
    with thread_lock(key):
        depth = getattr(_held, "depth", {})
        if depth.get(key):
            depth[key] += 1
            try:
                yield
            finally:
                depth[key] -= 1
            return
        if create_dir:
            lock_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            fh = open(lock_path, "a+b")
        except PermissionError:
            # The lock file may exist but not be writable. A lock can still be
            # taken on a read-only handle. If the file does not exist and its
            # folder is not writable, this raises again.
            try:
                fh = open(lock_path, "rb")
            except FileNotFoundError:
                raise
        try:
            if os.name == "nt" and os.fstat(fh.fileno()).st_size == 0:  # pragma: no cover
                fh.write(b"\0")
                fh.flush()
            lock_file(fh, what)
            depth[key] = 1
            _held.depth = depth
            try:
                yield
            finally:
                depth[key] = 0
                unlock_file(fh)
        finally:
            fh.close()

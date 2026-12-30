"""A lock that is exclusive across threads and across processes.

Used by the spend state (cost cap) and by the evidence log. A thread lock
serializes threads in one process, because an OS file lock is held per
process. A lock file serializes processes. Standard library only: fcntl
on POSIX, msvcrt on Windows.
"""
from __future__ import annotations

import errno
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
WIN_FILE_RETRY_TIMEOUT_S = 1.5

_registry_guard = threading.Lock()
_thread_locks: dict[str, threading.RLock] = {}
_held = threading.local()

# Known permanent errors (disk full, bad fd, I/O error, read-only fs, invalid
# parameter, missing path). Any other OSError from locking (including EAGAIN,
# EACCES, EDEADLOCK, WinError 5/32/33, or errno 0 from Windows/Wine CRT
# locking calls) is retried until timeout so transient contention never drops
# a stop.
_PERMANENT_LOCK_ERRNOS = {
    errno.EBADF,
    errno.ENOSPC,
    errno.EIO,
    errno.EINVAL,
    errno.EROFS,
    errno.EOPNOTSUPP,
    errno.ENOLCK,
    errno.ENODEV,
    errno.EISDIR,
    errno.ENOENT,
}
for _name in ("EDQUOT", "EFBIG", "ENOMEM"):
    _val = getattr(errno, _name, None)
    if _val is not None:
        _PERMANENT_LOCK_ERRNOS.add(_val)

_WIN_PERMANENT_ERRORS = {
    1,    # ERROR_INVALID_FUNCTION
    2,    # ERROR_FILE_NOT_FOUND
    3,    # ERROR_PATH_NOT_FOUND
    6,    # ERROR_INVALID_HANDLE
    19,   # ERROR_WRITE_PROTECT
    23,   # ERROR_CRC
    39,   # ERROR_HANDLE_DISK_FULL
    50,   # ERROR_NOT_SUPPORTED
    87,   # ERROR_INVALID_PARAMETER
    112,  # ERROR_DISK_FULL
}
_WIN_CONTENTION_ERRORS = {5, 32, 33}  # ACCESS_DENIED, SHARING_VIOLATION, LOCK_VIOLATION


def is_permanent_lock_error(exc: OSError) -> bool:
    """True only when exc is a known permanent error rather than lock contention."""
    winerror = getattr(exc, "winerror", None)
    if winerror is not None:
        return winerror in _WIN_PERMANENT_ERRORS
    return exc.errno in _PERMANENT_LOCK_ERRNOS


def is_lock_contention(exc: OSError) -> bool:
    """True when exc should be retried as transient lock contention."""
    return not is_permanent_lock_error(exc)


def is_win_sharing_error(exc: OSError) -> bool:
    """True when exc indicates a Windows open-file / sharing / access contention error."""
    if isinstance(exc, PermissionError):
        return True
    winerror = getattr(exc, "winerror", None)
    return winerror in _WIN_CONTENTION_ERRORS


def win_retry_replace(
    src: str | os.PathLike,
    dst: str | os.PathLike,
    *,
    timeout: float = WIN_FILE_RETRY_TIMEOUT_S,
) -> None:
    """Replace dst with src, retrying briefly on Windows if another program has dst open."""
    if os.name != "nt":
        os.replace(src, dst)
        return
    deadline = time.monotonic() + max(0.0, timeout)
    delay = 0.005
    while True:
        try:
            os.replace(src, dst)
            return
        except OSError as exc:
            if not is_win_sharing_error(exc):
                raise
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise
            time.sleep(min(delay, remaining))
            delay = min(delay * 2, 0.05)


def _lock_key(lock_path: str | os.PathLike) -> str:
    return os.path.normcase(str(Path(lock_path).resolve()))


def is_lock_held(lock_path: str | os.PathLike) -> bool:
    """Whether the current thread already holds file_lock(lock_path)."""
    try:
        key = _lock_key(lock_path)
    except (OSError, RuntimeError):
        return False
    depth = getattr(_held, "depth", {})
    return bool(depth.get(key))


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
        except OSError as exc:
            if not is_lock_contention(exc):
                raise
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
    key = _lock_key(lock_path)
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
        writable = True
        try:
            fh = open(lock_path, "a+b")
        except PermissionError:
            # The lock file may exist but not be writable. A lock can still be
            # taken on a read-only handle. If the file does not exist and its
            # folder is not writable, this raises again.
            writable = False
            try:
                fh = open(lock_path, "rb")
            except FileNotFoundError:
                raise
        try:
            if os.name == "nt" and writable:  # pragma: no cover
                # The first writer puts one byte in a new, empty lock file so
                # that byte 0 can be locked. If another process already holds
                # that lock, writing that byte raises a contention error. Wait
                # and try again only on contention; permanent write errors
                # (such as ENOSPC or EIO) raise at once. Once the other process
                # has written the byte, the size is no longer 0 and nothing is
                # written here.
                # os.write goes straight to the OS, so a failed write leaves
                # nothing in the Python buffer of fh to be written later by
                # seek(), unlock or close().
                deadline = time.monotonic() + LOCK_TIMEOUT_S
                while os.fstat(fh.fileno()).st_size == 0:
                    try:
                        os.write(fh.fileno(), b"\0")
                    except OSError as exc:
                        if not is_lock_contention(exc):
                            raise
                        if time.monotonic() > deadline:
                            raise TimeoutError(f"could not lock {what} in time") from exc
                        time.sleep(0.005)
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

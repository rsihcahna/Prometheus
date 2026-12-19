# SPDX-License-Identifier: AGPL-3.0-only
"""Process locks released by the OS if a local worker exits unexpectedly."""

from __future__ import annotations

import os
import time
from contextlib import contextmanager
from importlib import import_module
from pathlib import Path
from typing import Any


@contextmanager
def local_lock(path: Path, *, cancelled=lambda: False):
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise ValueError("Local lock must not be a symbolic link")
    with path.open("a+b") as handle:
        if path.stat().st_size == 0:
            handle.write(b"0")
            handle.flush()
        acquired = False
        try:
            while not acquired:
                if cancelled():
                    raise InterruptedError("Local job cancelled while queued")
                try:
                    if os.name == "nt":
                        import msvcrt

                        handle.seek(0)
                        msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                    else:
                        unix_locks: Any = import_module("fcntl")
                        unix_locks.flock(handle.fileno(), unix_locks.LOCK_EX | unix_locks.LOCK_NB)
                    acquired = True
                except OSError:
                    time.sleep(0.1)
            yield
        finally:
            if acquired:
                if os.name == "nt":
                    import msvcrt

                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    unix_locks = import_module("fcntl")
                    unix_locks.flock(handle.fileno(), unix_locks.LOCK_UN)

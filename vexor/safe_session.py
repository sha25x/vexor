"""
Atomic JSON session persistence.

Wraps write-to-temp + fsync + os.rename so a crash mid-write
never leaves a half-written session file.
"""

import threading
import json
import tempfile
import os
import sys
import time


class SafeSessionWriter:

    def __init__(self, path: str):
        self.path = path
        # ponytail: global lock, per-session locks if multi-session needed
        self._lock = threading.Lock()

    def write(self, data: dict) -> None:
        """Atomic write: temp file → fsync → rename. Lock must be held by caller or acquired here."""
        target_dir = os.path.dirname(self.path) or "."
        fd = None
        tmp_path = None
        try:
            fd, tmp_path = tempfile.mkstemp(dir=target_dir, suffix=".tmp")
            os.write(fd, json.dumps(data, indent=2).encode("utf-8"))
            os.fsync(fd)
            os.close(fd)
            fd = None
            os.replace(tmp_path, self.path)
            tmp_path = None  # rename succeeded, nothing to clean up
        except BaseException:
            if fd is not None:
                os.close(fd)
            if tmp_path is not None:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
            raise

    def read(self) -> dict:
        """Read session JSON. Returns {} on missing/corrupt file."""
        try:
            with open(self.path, "r") as f:
                return json.load(f)
        except (FileNotFoundError, json.JSONDecodeError, OSError) as exc:
            print(f"Warning: could not read {self.path}: {exc}", file=sys.stderr)
            return {}

    def update(self, fn: callable) -> None:
        """Read-modify-write under lock. fn(state) -> new_state."""
        with self._lock:
            state = self.read()
            new_state = fn(state)
            self.write(new_state)

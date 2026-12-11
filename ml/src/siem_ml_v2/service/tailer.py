"""Byte-offset JSONL tailing across rotation and copytruncate."""
from collections import Counter
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import time


@dataclass(slots=True)
class Position:
    inode: int = 0
    offset: int = 0
    file_id: int = 0
    anchor: bytes = b""
    discarding: bool = False


class AlertTailer:
    def __init__(self, path, checkpoint=None, *, max_line_bytes=1024 * 1024):
        self.path = Path(path)
        self.position = checkpoint or Position()
        self.max_line = max_line_bytes
        self.stats = Counter()
        self.handle = None

    def close(self):
        if self.handle:
            self.handle.close()
            self.handle = None

    def _open(self):
        if self.handle:
            return True
        try:
            current = self.path.stat()
        except FileNotFoundError:
            current = None
        path = self.path
        pos = self.position
        if pos.inode and (current is None or current.st_ino != pos.inode):
            for candidate in self.path.parent.glob(self.path.name + "*"):
                try:
                    if candidate.is_file() and candidate.stat().st_ino == pos.inode:
                        path = candidate
                        break
                except FileNotFoundError:
                    continue
            else:
                raise FileNotFoundError("checkpoint inode unavailable; preserve rotated alert files")
        try:
            self.handle = path.open("rb")
        except FileNotFoundError:
            return False
        import os
        stat = os.fstat(self.handle.fileno())
        if not pos.inode:
            pos.inode = stat.st_ino
        if stat.st_ino != pos.inode:
            self.close()
            return False
        return True

    def _anchor(self):
        end = self.position.offset
        self.handle.seek(max(0, end - 128))
        return hashlib.blake2s(self.handle.read(min(end, 128)), digest_size=16).digest() if end else b""

    def read(self, limit):
        """Return (record, monotonic read time) pairs, advancing complete/rejected bytes."""
        import os
        rows = []
        steps = 0
        while steps < limit and self._open():
            pos = self.position
            handle = self.handle
            if os.fstat(handle.fileno()).st_size < pos.offset or pos.anchor != self._anchor():
                self.stats["truncation"] += 1
                self.position = pos = Position(pos.inode, file_id=pos.file_id + 1)
            handle.seek(pos.offset)
            while steps < limit:
                raw = handle.readline(self.max_line + 1)
                if not raw:
                    break
                if not pos.discarding and len(raw) <= self.max_line and not raw.endswith(b"\n"):
                    break
                steps += 1
                pos.offset = handle.tell()
                if pos.discarding or len(raw) > self.max_line:
                    if not pos.discarding:
                        self.stats["too_long"] += 1
                    pos.discarding = not raw.endswith(b"\n")
                    continue
                try:
                    value = json.loads(raw)
                    if not isinstance(value, dict):
                        raise ValueError("expected JSON object")
                except (ValueError, UnicodeError, RecursionError):
                    self.stats["invalid_json"] += 1
                    continue
                rows.append((value, time.monotonic()))
            pos.anchor = self._anchor()
            if steps == limit:
                break
            try:
                current = self.path.stat()
            except FileNotFoundError:
                break
            if current.st_ino == pos.inode:
                break
            if raw or pos.discarding:
                self.stats["incomplete_rotation"] += 1
            self.stats["rotation"] += 1
            self.close()
            self.position = Position(current.st_ino, file_id=pos.file_id + 1)
        return rows

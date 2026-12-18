"""Bounded storage for original uploaded files.

Only SHA-256 identifiers are exposed to logs and the web API. Client-provided
filenames are never used as filesystem paths.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import stat
import threading
import time
import uuid


FILE_ID = re.compile(r"^[a-f0-9]{64}$")


class StoredFileStore:
    def __init__(self, config: dict):
        self.config = config
        self.enabled = config["enabled"]
        self.directory = Path(config["directory"])
        self.lock = threading.Lock()
        if self.enabled:
            self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            try:
                self.directory.chmod(0o700)
            except OSError:
                pass

    def _files(self) -> list[Path]:
        result = []
        if not self.directory.exists():
            return result
        for candidate in self.directory.iterdir():
            if candidate.name.endswith(".blob") and FILE_ID.fullmatch(candidate.stem):
                try:
                    if candidate.is_file() and not candidate.is_symlink():
                        result.append(candidate)
                except OSError:
                    continue
        return result

    def cleanup(self, required_bytes: int = 0) -> None:
        if not self.enabled:
            return
        now = time.time()
        cutoff = now - self.config["retention_days"] * 86400
        entries = []
        total = 0
        for candidate in self._files():
            try:
                info = candidate.stat()
            except OSError:
                continue
            if info.st_mtime < cutoff:
                try:
                    candidate.unlink()
                except OSError:
                    pass
                continue
            entries.append((info.st_mtime, info.st_size, candidate))
            total += info.st_size
        maximum = self.config["max_total_bytes"]
        for _modified, size, candidate in sorted(entries):
            if total + required_bytes <= maximum:
                break
            try:
                candidate.unlink()
                total -= size
            except OSError:
                continue

    def store(self, payload: bytes) -> tuple[str | None, bool, str | None]:
        if not self.enabled:
            return None, False, "stored_file_storage_disabled"
        if len(payload) > self.config["max_file_bytes"]:
            return None, False, "stored_file_size_limit"
        identifier = hashlib.sha256(payload).hexdigest()
        destination = self.directory / f"{identifier}.blob"
        with self.lock:
            self.cleanup(len(payload))
            if destination.exists() and not destination.is_symlink():
                try:
                    os.utime(destination, None)
                except OSError:
                    pass
                return identifier, True, None
            current = sum(item.stat().st_size for item in self._files())
            if current + len(payload) > self.config["max_total_bytes"]:
                return None, False, "stored_file_total_size_limit"
            temporary = self.directory / f".{identifier}.{uuid.uuid4().hex}.tmp"
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            descriptor = os.open(temporary, flags, 0o600)
            try:
                with os.fdopen(descriptor, "wb", closefd=True) as target:
                    target.write(payload)
                    target.flush()
                    os.fsync(target.fileno())
                os.replace(temporary, destination)
            finally:
                try:
                    temporary.unlink(missing_ok=True)
                except OSError:
                    pass
            return identifier, True, None

    def open(self, identifier: str):
        if not self.enabled or not FILE_ID.fullmatch(identifier):
            raise FileNotFoundError(identifier)
        path = self.directory / f"{identifier}.blob"
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor = os.open(path, flags)
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            os.close(descriptor)
            raise FileNotFoundError(identifier)
        return os.fdopen(descriptor, "rb", closefd=True), info.st_size

    def exists(self, identifier: str) -> bool:
        if not self.enabled or not FILE_ID.fullmatch(identifier):
            return False
        try:
            candidate = self.directory / f"{identifier}.blob"
            return candidate.is_file() and not candidate.is_symlink()
        except OSError:
            return False


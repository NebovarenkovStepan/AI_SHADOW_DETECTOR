from __future__ import annotations

import json
from pathlib import Path
import threading


class JsonlWriter:
    def __init__(self, path: str, max_bytes: int, backups: int):
        self.path = Path(path)
        self.max_bytes = max_bytes
        self.backups = backups
        self.lock = threading.Lock()

    def _rotate(self, incoming: int) -> None:
        if not self.path.exists() or self.path.stat().st_size + incoming <= self.max_bytes:
            return
        oldest = self.path.with_name(f"{self.path.name}.{self.backups}")
        if oldest.exists():
            oldest.unlink()
        for number in range(self.backups - 1, 0, -1):
            source = self.path.with_name(f"{self.path.name}.{number}")
            if source.exists():
                source.replace(self.path.with_name(f"{self.path.name}.{number + 1}"))
        self.path.replace(self.path.with_name(f"{self.path.name}.1"))

    def write_many(self, events: list[dict]) -> None:
        if not events:
            return
        payload = "".join(json.dumps(item, ensure_ascii=False, separators=(",", ":")) + "\n" for item in events)
        encoded_size = len(payload.encode("utf-8"))
        with self.lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._rotate(encoded_size)
            with self.path.open("a", encoding="utf-8", newline="\n") as target:
                target.write(payload)
                target.flush()

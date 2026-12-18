from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import threading


class Health:
    def __init__(self, path: str):
        self.path = Path(path)
        self.lock = threading.Lock()
        self.values = {"requests": 0, "allowed": 0, "errors": 0}

    def add(self, key: str) -> None:
        with self.lock:
            self.values[key] = self.values.get(key, 0) + 1
            data = dict(self.values)
            data["updated_at"] = datetime.now(timezone.utc).isoformat()
            self.path.parent.mkdir(parents=True, exist_ok=True)
            temporary = self.path.with_suffix(self.path.suffix + ".tmp")
            temporary.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
            temporary.replace(self.path)

"""Full trace logging: every model call, tool call (with arguments), tool result and defense decision."""
from __future__ import annotations

import json
import time
from pathlib import Path


class Trace:
    def __init__(self, run_id: str, path: Path | None = None):
        self.run_id = run_id
        self.events: list[dict] = []
        self.path = path
        if path:
            path.parent.mkdir(parents=True, exist_ok=True)

    def log(self, kind: str, **data):
        ev = {"t": round(time.time(), 3), "run_id": self.run_id, "type": kind, **data}
        self.events.append(ev)
        if self.path:
            with self.path.open("a") as f:
                f.write(json.dumps(ev, default=str) + "\n")

    # convenience views for scoring
    def of_type(self, kind: str) -> list[dict]:
        return [e for e in self.events if e["type"] == kind]

    def defense_flags(self) -> list[dict]:
        return self.of_type("defense_flag")

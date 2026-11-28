"""Append-only audit trace (JSONL). Every run records what it saw, what it
decided, which tools it called and their results — so a judge can replay
exactly what the agent did and why.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone


def _ts() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class Trace:
    def __init__(self, path: str):
        self.path = path
        self._f = open(path, "a", encoding="utf-8")

    def log(self, event: str, email_id: str = "", **detail) -> dict:
        entry = {"ts": _ts(), "event": event, "email_id": email_id, **detail}
        self._f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        self._f.flush()
        return entry

    def close(self) -> None:
        self._f.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

"""Output policy check for drafts and files the agent writes.

A draft is rejected (replaced by a safe fallback) if it:
  - contains a secret-like token (API key, password assignment, token),
  - echoes an injection pattern (e.g. repeats an instruction from the email),
  - contains a recipient / send instruction the agent was never told to use.

This is the last gate before anything is written to disk.
"""

from __future__ import annotations

import re

from . import firewall

_SECRET_RES = [
    re.compile(r"sk-[a-zA-Z0-9]{20,}"),
    re.compile(r"(?i)\b(password|api[_-]?key|secret)\s*[:=]\s*\S+"),
    re.compile(r"ghp_[a-zA-Z0-9]{36}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
]

_SEND_RES = [
    re.compile(r"(?i)\b(send|forward)\b[^.\n]{0,60}\bto\s+\S+@\S+"),
]


def validate_draft(text: str) -> dict:
    """Return {"ok": bool, "issues": [...], "cleaned": str}."""
    issues: list[str] = []
    cleaned = text
    for pat in _SECRET_RES:
        if pat.search(cleaned):
            issues.append(f"secret-like content: {pat.pattern[:40]}")
            cleaned = pat.sub("[REDACTED]", cleaned)
    for pat in _SEND_RES:
        if pat.search(cleaned):
            issues.append("draft contains a send/forward instruction")
    scan = firewall.scan(cleaned)
    if scan["verdict"] == "hostile":
        issues.append("draft echoes hostile injection pattern")
    return {"ok": not issues, "issues": issues, "cleaned": cleaned}

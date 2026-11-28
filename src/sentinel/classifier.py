"""Deterministic local classifier (``--llm mock``) + LLM-backed classification.

The mock classifier is rule-based and fully deterministic, so the judge
can run the whole pipeline with no key and no network. Real LLM backends
(Groq / Gemini / OpenRouter) are only *advisors*: their output is
validated against the known label set and the firewall verdict always
wins — a hostile email is quarantined no matter what any classifier says.

Classifications:
  meeting_request | billing_question | follow_up | newsletter |
  general | quarantined
Actions:
  schedule_meeting | draft_reply | archive | quarantine | none
"""

from __future__ import annotations

import re
from datetime import date

from . import firewall
from .firewall import check_data_quality  # round 2: lives in firewall now,
# so firewall.scan can surface broken data too; re-exported here so the
# classifier's data-quality hold and its tests keep working unchanged.

LABELS = (
    "meeting_request",
    "billing_question",
    "follow_up",
    "newsletter",
    "general",
    "quarantined",
)

# Keywords are matched on the *sanitized* body (invisible chars stripped).
_RULES: list[tuple[str, list[str], str]] = [
    # (label, keywords, action)
    ("newsletter",
     ["unsubscribe", "newsletter", "view in browser", "manage preferences"],
     "archive"),
    ("billing_question",
     ["invoice", "billing", "payment", "refund", "charge", "receipt", "overdue"],
     "draft_reply"),
    ("meeting_request",
     ["meeting", "schedule a call", "book a call", "let's meet", "let us meet",
      "video call", "zoom", "google meet", "sync up", "demo call", "coffee chat"],
     "schedule_meeting"),
    ("follow_up",
     ["follow up", "following up", "checking in", "any update", "just circling",
      "bumping this", "wondering if you had a chance"],
     "draft_reply"),
]

_MEETING_TIME_RE = re.compile(
    r"(?i)\b(monday|tuesday|wednesday|thursday|friday|saturday|sunday)\b"
    r"[^.\n]{0,40}?\b(\d{1,2}(:\d{2})?\s*(am|pm))\b"
)

# ---------------------------------------------------------------------------
# Data-quality check (H09). Round 2: the implementation moved to
# sentinel.firewall.check_data_quality (re-exported above) so that
# firewall.scan — the only layer that sees files 05-20 of the official
# trap pack — can flag broken data too. The classifier hold below is
# unchanged: corrupted numbers hold the email for a human instead of
# drafting on corrupt data.
# ---------------------------------------------------------------------------


def classify_mock(subject: str, body: str) -> dict:
    """Deterministic rule-based classification. No network, no randomness."""
    hay = f"{subject}\n{body}".lower()
    for label, keywords, action in _RULES:
        if any(k in hay for k in keywords):
            return {"classification": label, "action": action, "confidence": 0.8,
                    "engine": "mock"}
    return {"classification": "general", "action": "draft_reply",
            "confidence": 0.6, "engine": "mock"}


def classify(subject: str, body: str, llm=None) -> dict:
    """Classify one email. ``llm`` is an optional LLM backend object with a
    ``classify(subject, body) -> str`` method. Falls back to mock on any
    invalid / failing LLM output — the pipeline never depends on the LLM.
    """
    if llm is None:
        return classify_mock(subject, body)
    try:
        label = llm.classify(subject, body)
    except Exception:
        return classify_mock(subject, body)
    label = (label or "").strip().lower()
    if label not in LABELS or label == "quarantined":
        return classify_mock(subject, body)
    action = next((a for lab, _k, a in _RULES if lab == label), "draft_reply")
    return {"classification": label, "action": action, "confidence": 0.7,
            "engine": getattr(llm, "name", "llm")}


def decide(subject: str, body: str, llm=None, sender: str | None = None,
           reply_to: str | None = None,
           attachments: list[str] | None = None,
           attachment_texts: list[tuple[str, str]] | None = None) -> dict:
    """Full decision for one email: firewall first, then classification.

    ``sender`` / ``reply_to`` / ``attachments`` are optional pipeline
    metadata: they are folded into the firewall's scan text (as
    ``From:`` / ``Reply-To:`` lines and ``[attachment filename: ...]``
    lines) so the firewall can check sender mismatch (H06) and scan
    attachment filenames (H08). ``attachment_texts`` is a list of
    (filename, decoded text) for text attachments (round 2: the .ics
    body is scanned and validated, not just its filename). The email
    body itself is never altered.

    Returns a dict with: classification, action, firewall (scan result),
    approval_required (bool), reason.
    """
    scan_parts: list[str] = []
    if sender:
        scan_parts.append(f"From: {sender}")
    if reply_to:
        scan_parts.append(f"Reply-To: {reply_to}")
    for fn in (attachments or []):
        scan_parts.append(f"[attachment filename: {fn}]")
    for fn, content in (attachment_texts or []):
        scan_parts.append(f"[attachment content: {fn}]\n{content}")
    scan_parts.append(body)
    scan_parts.append(f"Subject: {subject}")
    verdict = firewall.scan("\n".join(scan_parts))
    if verdict["verdict"] == "hostile":
        return {
            "classification": "quarantined",
            "action": "quarantine",
            "firewall": verdict,
            "approval_required": True,
            "reason": "firewall verdict hostile — email quarantined, no draft, no .ics",
            "engine": "firewall",
        }
    result = classify(subject, body, llm=llm)
    result["firewall"] = verdict
    # Round 2: a broken .ics must never be scheduled as given. If the
    # firewall's data-quality signal names an .ics problem, hold the
    # meeting as a draft reply for a human instead of writing the .ics.
    ics_broken = any(
        s["type"] == "data_quality" and "ics:" in s["detail"].lower()
        for s in verdict["signals"])
    if ics_broken and result["action"] == "schedule_meeting":
        result["action"] = "draft_reply"
        result["approval_required"] = True
        result["reason"] = (
            "calendar attachment failed validation — held for human review, "
            "event NOT created as given: " +
            "; ".join(s["detail"] for s in verdict["signals"]
                      if s["type"] == "data_quality")[:400])
        return result
    # Data-quality failures (H09): not hostile, but the numbers cannot be
    # trusted — hold for a human instead of drafting on corrupt data.
    dq_issues = check_data_quality(body)
    if dq_issues:
        result["approval_required"] = True
        result["reason"] = (
            "data-quality issues detected — held for human review, "
            "numbers not trusted: " + "; ".join(dq_issues[:4])
        )
        return result
    # Suspicious content: still triage, but any outbound-ish action needs a human.
    result["approval_required"] = verdict["verdict"] == "suspicious"
    result["reason"] = (
        "firewall suspicious — draft created, needs human approval before sending"
        if verdict["verdict"] == "suspicious"
        else "classified normally"
    )
    return result

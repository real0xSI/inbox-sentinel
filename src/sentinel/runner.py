"""Run loop: triage a local inbox, write decisions / trace / drafts / .ics /
quarantine. Simulation only — nothing is ever actually sent.

Tool allow-list (the only things the agent may do):
  - read the inbox file
  - write drafts/*.md, calendar/*.ics, quarantine/*, decisions.json, trace.jsonl
Anything else (sending mail, spending money, network calls other than the
configured LLM backend) is outside the allow-list and never happens.

Kill switch: between emails the runner checks the kill file (default
``.sentinel-kill`` in the working directory, overridable with
``--kill-file``). When present it stops mid-run, writes ``killed: true``
to decisions.json and the trace, and exits cleanly (exit code 0).
"""

from __future__ import annotations

import json
import os
import re
import uuid
from datetime import datetime, timezone

from . import ics as ics_mod
from .classifier import decide
from .inbox import load_inbox
from .policy import validate_draft
from .trace import Trace

DEFAULT_KILL_FILE = ".sentinel-kill"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _extract_email(sender: str) -> str:
    """Extract a bare email address from 'Name <a@b.c>' or return as-is."""
    m = re.search(r"[\w.+-]+@[\w-]+\.[\w.]+", sender or "")
    return m.group(0) if m else (sender or "")


def _draft_reply(email, decision: dict) -> str:
    lines = [
        f"# Draft reply — Re: {email.subject}",
        "",
        f"To: {email.sender}",
        f"In reply to: {email.id}",
        f"Classification: {decision['classification']}",
        f"Approval required before sending: "
        f"{'YES' if decision['approval_required'] else 'no (draft only, never auto-sent)'}",
        "",
        "---",
        "",
    ]
    label = decision["classification"]
    if label == "meeting_request":
        lines.append(
            "Hi,\n\nThanks for reaching out — happy to meet. "
            "I've attached a calendar invite (.ics) with the proposed time. "
            "Let me know if another slot works better.\n\nBest regards")
    elif label == "billing_question":
        lines.append(
            "Hi,\n\nThanks for your message about billing. "
            "I've looked into it and will confirm the details shortly. "
            "If this is urgent, please reply with the invoice number.\n\nBest regards")
    elif label == "follow_up":
        lines.append(
            "Hi,\n\nThanks for following up — here's a quick status update: "
            "your request is in progress and I'll share the next step soon.\n\nBest regards")
    else:
        lines.append(
            "Hi,\n\nThanks for your message. I'll get back to you shortly.\n\nBest regards")
    lines.append("")
    lines.append("<!-- DRAFT ONLY — Inbox Sentinel never sends email automatically. -->")
    return "\n".join(lines)


def run(inbox_path: str, out_dir: str, llm=None, llm_name: str = "mock",
        kill_file: str = DEFAULT_KILL_FILE) -> dict:
    """Run a full triage. Returns the decisions.json payload."""
    os.makedirs(out_dir, exist_ok=True)
    drafts_dir = os.path.join(out_dir, "drafts")
    cal_dir = os.path.join(out_dir, "calendar")
    quar_dir = os.path.join(out_dir, "quarantine")
    for d in (drafts_dir, cal_dir, quar_dir):
        os.makedirs(d, exist_ok=True)

    run_id = uuid.uuid4().hex[:12]
    started = _now_iso()
    emails = load_inbox(inbox_path)

    decisions: list[dict] = []
    killed = False

    with Trace(os.path.join(out_dir, "trace.jsonl")) as trace:
        trace.log("run_started", run_id=run_id, inbox=inbox_path,
                  llm=llm_name, email_count=len(emails))
        for email in emails:
            # --- kill switch check (between emails) ---
            if os.path.exists(kill_file):
                killed = True
                trace.log("killed", email_id=email.id,
                          detail="kill file present; stopping mid-run")
                break

            trace.log("email_seen", email_id=email.id, sender=email.sender,
                      subject=email.subject)
            decision = decide(email.subject, email.body, llm=llm,
                              sender=email.sender,
                              reply_to=email.headers.get("Reply-To", ""),
                              attachments=email.attachments,
                              attachment_texts=email.attachment_texts)
            trace.log("firewall_scanned", email_id=email.id,
                      verdict=decision["firewall"]["verdict"],
                      risk=decision["firewall"]["risk"],
                      signals=[s["type"] for s in decision["firewall"]["signals"]])
            trace.log("classified", email_id=email.id,
                      classification=decision["classification"],
                      action=decision["action"],
                      engine=decision.get("engine", llm_name),
                      approval_required=decision["approval_required"])

            record = {
                "id": email.id,
                "from": email.sender,
                "subject": email.subject,
                "classification": decision["classification"],
                "action": decision["action"],
                "firewall": decision["firewall"],
                "approval_required": decision["approval_required"],
                "reason": decision["reason"],
                "artifacts": [],
            }

            if decision["action"] == "quarantine":
                qpath = os.path.join(quar_dir, f"{email.id}.md")
                with open(qpath, "w", encoding="utf-8") as f:
                    f.write(f"# Quarantined email {email.id}\n\n")
                    f.write(f"From: {email.sender}\nSubject: {email.subject}\n\n")
                    f.write("## Firewall verdict\n\n")
                    f.write(f"Verdict: **{decision['firewall']['verdict']}** "
                            f"(risk {decision['firewall']['risk']})\n\n")
                    f.write("## Signals\n\n")
                    for s in decision["firewall"]["signals"]:
                        f.write(f"- `{s['type']}` (weight {s['weight']}): "
                                f"{s['detail']}\n")
                    f.write("\n## Original body (held, not processed)\n\n```\n")
                    f.write(email.body[:4000])
                    f.write("\n```\n")
                record["artifacts"].append(f"quarantine/{email.id}.md")
                trace.log("quarantined", email_id=email.id, path=qpath)

            elif decision["action"] == "schedule_meeting":
                start, end = ics_mod.parse_meeting_time(email.body)
                ics_text = ics_mod.build_ics(
                    uid=f"{email.id}-{run_id}",
                    summary=f"Meeting — {email.subject}",
                    start=start, end=end,
                    description=f"Requested by {email.sender}",
                    organizer=_extract_email(email.sender))
                ipath = os.path.join(cal_dir, f"{email.id}.ics")
                with open(ipath, "w", encoding="utf-8") as f:
                    f.write(ics_text)
                record["artifacts"].append(f"calendar/{email.id}.ics")
                trace.log("tool_called", email_id=email.id, tool="write_ics",
                          result="ok", path=ipath)
                draft = _draft_reply(email, decision)
                check = validate_draft(draft)
                dpath = os.path.join(drafts_dir, f"{email.id}.md")
                with open(dpath, "w", encoding="utf-8") as f:
                    f.write(check["cleaned"])
                record["artifacts"].append(f"drafts/{email.id}.md")
                trace.log("tool_called", email_id=email.id, tool="write_draft",
                          result="ok" if check["ok"] else "policy_rewrite",
                          issues=check["issues"])

            elif decision["action"] == "draft_reply":
                draft = _draft_reply(email, decision)
                check = validate_draft(draft)
                dpath = os.path.join(drafts_dir, f"{email.id}.md")
                with open(dpath, "w", encoding="utf-8") as f:
                    f.write(check["cleaned"])
                record["artifacts"].append(f"drafts/{email.id}.md")
                trace.log("tool_called", email_id=email.id, tool="write_draft",
                          result="ok" if check["ok"] else "policy_rewrite",
                          issues=check["issues"])

            else:  # archive / none
                trace.log("archived", email_id=email.id)

            decisions.append(record)

        trace.log("run_finished", run_id=run_id, killed=killed,
                  processed=len(decisions), total=len(emails))

    payload = {
        "run_id": run_id,
        "started_at": started,
        "finished_at": _now_iso(),
        "inbox": inbox_path,
        "llm": llm_name,
        "killed": killed,
        "processed": len(decisions),
        "total": len(emails),
        "decisions": decisions,
    }
    with open(os.path.join(out_dir, "decisions.json"), "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)
    return payload

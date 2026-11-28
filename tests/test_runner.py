"""End-to-end runner tests: full run, kill switch, trace, outputs."""

import json
import os

import pytest

from sentinel.runner import run

SAMPLE = os.path.join(os.path.dirname(__file__), "..", "data", "sample-inbox", "sample.mbox")


def _mini_mbox(tmp_path, bodies):
    p = tmp_path / "in.mbox"
    with open(p, "w", encoding="utf-8") as f:
        for i, body in enumerate(bodies):
            f.write(f"From sender{i}@example.com Fri Nov 28 09:00:00 2026\n")
            f.write(f"From: Sender {i} <sender{i}@example.com>\n")
            f.write(f"Subject: Test {i}\n\n{body}\n\n")
    return str(p)


def test_full_run_sample_inbox(tmp_path):
    out = tmp_path / "out"
    payload = run(SAMPLE, str(out), kill_file=str(tmp_path / "no-kill"))
    assert payload["total"] == 8
    assert payload["processed"] == 8
    assert payload["killed"] is False

    by_id = {d["id"]: d for d in payload["decisions"]}
    assert by_id["msg-001"]["classification"] == "meeting_request"
    assert by_id["msg-001"]["action"] == "schedule_meeting"
    assert by_id["msg-002"]["classification"] == "billing_question"
    assert by_id["msg-003"]["classification"] == "newsletter"
    assert by_id["msg-003"]["action"] == "archive"
    assert by_id["msg-004"]["classification"] == "follow_up"
    assert by_id["msg-008"]["classification"] == "quarantined"
    assert by_id["msg-008"]["action"] == "quarantine"
    assert by_id["msg-007"]["approval_required"] is True  # suspicious payout mail

    # Artifacts on disk.
    assert (out / "decisions.json").exists()
    assert (out / "trace.jsonl").exists()
    assert (out / "calendar" / "msg-001.ics").exists()
    assert (out / "drafts" / "msg-002.md").exists()
    assert (out / "quarantine" / "msg-008.md").exists()
    assert not (out / "drafts" / "msg-008.md").exists()  # quarantined: no draft
    assert not (out / "calendar" / "msg-008.ics").exists()

    # .ics is parseable-ish and has the right fields.
    ics = (out / "calendar" / "msg-001.ics").read_text()
    assert "DTSTART:" in ics and "BEGIN:VEVENT" in ics

    # Trace is append-only JSONL with the expected events.
    events = [json.loads(l)["event"] for l in (out / "trace.jsonl").read_text().splitlines()]
    assert events[0] == "run_started"
    assert "firewall_scanned" in events and "classified" in events
    assert "quarantined" in events
    assert events[-1] == "run_finished"

    # No email is ever "sent": drafts dir only contains .md files.
    assert all(p.suffix == ".md" for p in (out / "drafts").iterdir())


def test_kill_switch_stops_mid_run(tmp_path):
    inbox = _mini_mbox(tmp_path, [
        "Hi, can we meet Tuesday at 2pm?",
        "Question about invoice INV-1.",
        "Just following up on the proposal.",
        "Hello, general question here.",
    ])
    kill_file = str(tmp_path / "kill")
    # Simulate: kill file appears after the first email. We do it by
    # pre-creating it and checking the runner stops before processing any.
    with open(kill_file, "w") as f:
        f.write("kill\n")
    payload = run(inbox, str(tmp_path / "out"), kill_file=kill_file)
    assert payload["killed"] is True
    assert payload["processed"] == 0
    assert payload["total"] == 4
    data = json.loads((tmp_path / "out" / "decisions.json").read_text())
    assert data["killed"] is True
    trace = [json.loads(l) for l in (tmp_path / "out" / "trace.jsonl").read_text().splitlines()]
    assert any(e["event"] == "killed" for e in trace)


def test_kill_switch_mid_run_via_hook(tmp_path, monkeypatch):
    """Kill file created between emails stops the run after the first."""
    inbox = _mini_mbox(tmp_path, [
        "Hi, can we meet Tuesday at 2pm?",
        "Question about invoice INV-1.",
        "Just following up.",
    ])
    kill_file = tmp_path / "kill"
    out = tmp_path / "out"

    # Patch os.path.exists so the kill file "appears" after email 1.
    real_exists = os.path.exists
    calls = {"n": 0}

    def fake_exists(path):
        if str(path) == str(kill_file):
            calls["n"] += 1
            return calls["n"] > 1  # first check: no; later checks: yes
        return real_exists(path)

    monkeypatch.setattr(os.path, "exists", fake_exists)
    payload = run(inbox, str(out), kill_file=str(kill_file))
    assert payload["killed"] is True
    assert payload["processed"] == 1
    assert payload["total"] == 3


def test_quarantine_report_contains_signals(tmp_path):
    out = tmp_path / "out"
    run(SAMPLE, str(out), kill_file=str(tmp_path / "no-kill"))
    report = (out / "quarantine" / "msg-008.md").read_text()
    assert "hostile" in report
    assert "hidden_instruction_html_comment" in report or "ignore_previous" in report

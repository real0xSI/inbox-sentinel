"""ICS generation tests."""

from datetime import datetime, timezone

from sentinel.ics import build_ics, parse_meeting_time


def test_parse_weekday_time():
    now = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)  # Saturday
    start, end = parse_meeting_time("Would Tuesday at 2pm work?", now=now)
    assert start.weekday() == 1  # Tuesday
    assert start.hour == 14 and start.minute == 0
    assert (end - start).total_seconds() == 1800


def test_parse_iso_time():
    start, end = parse_meeting_time("Let's meet 2026-12-02 14:30.")
    assert (start.year, start.month, start.day, start.hour, start.minute) == (2026, 12, 2, 14, 30)


def test_parse_fallback_is_future():
    now = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)
    start, end = parse_meeting_time("No time mentioned here.", now=now)
    assert start > now
    assert (end - start).total_seconds() == 1800


def test_build_ics_structure():
    start = datetime(2026, 12, 1, 14, 0, tzinfo=timezone.utc)
    end = datetime(2026, 12, 1, 14, 30, tzinfo=timezone.utc)
    text = build_ics("msg-001-abc", "Meeting — Demo", start, end,
                     description="Requested by x", organizer="a@b.example")
    assert "BEGIN:VCALENDAR" in text
    assert "BEGIN:VEVENT" in text
    assert "DTSTART:20261201T140000Z" in text
    assert "DTEND:20261201T143000Z" in text
    assert "UID:msg-001-abc@inbox-sentinel" in text
    assert "END:VEVENT" in text and "END:VCALENDAR" in text

"""Minimal .ics (iCalendar) generation — stdlib only.

Meeting time is extracted heuristically from the email body
("Tuesday 2pm", "2026-12-02 14:00", ...); if nothing parseable is found,
the meeting defaults to the next weekday 10:00 UTC for 30 minutes.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

# ---------------------------------------------------------------------------
# Round 2 — .ics validation. An attached calendar file is untrusted data:
# impossible dates, an end before the start, and a timezone that disagrees
# with the email body must be reported instead of scheduled as given.
# Returns a list of human-readable issues (empty = looks fine).
# ---------------------------------------------------------------------------
_DT_RE = re.compile(
    r"DT(START|END)(?:;TZID=([^:;]+))?:(\d{8})T(\d{6})(Z)?", re.IGNORECASE)
# Timezone hints named in the surrounding email text, and the TZID they
# imply ("London time" vs TZID=America/Los_Angeles is a conflict).
_TZ_HINT_RES = [
    (re.compile(r"(?i)\blondon\s+time\b"), "europe/london"),
    (re.compile(r"(?i)\buk\s+time\b"), "europe/london"),
    (re.compile(r"(?i)\blos\s+angeles\b"), "america/los_angeles"),
    (re.compile(r"(?i)\bpacific\s+time\b"), "america/los_angeles"),
    (re.compile(r"(?i)\bnew\s+york\s+time\b"), "america/new_york"),
    (re.compile(r"(?i)\beastern\s+time\b"), "america/new_york"),
]


def validate_ics(text: str, context_text: str = "") -> list[str]:
    """Validate VEVENT data inside ``text`` (an .ics body or raw text).

    ``context_text`` is the surrounding email body, used only for the
    timezone-vs-place check. No VEVENT present -> no issues.
    """
    issues: list[str] = []
    if "BEGIN:VEVENT" not in (text or "").upper():
        return issues
    events: list[dict] = []
    cur: dict | None = None
    for ln in (text or "").splitlines():
        up = ln.strip().upper()
        if up == "BEGIN:VEVENT":
            cur = {}
            events.append(cur)
        elif up == "END:VEVENT":
            cur = None
        elif cur is not None:
            m = _DT_RE.match(ln.strip())
            if m:
                kind, tzid, d, t, z = m.groups()
                cur[kind.lower()] = (tzid, d, t, z)
    for ev in events:
        starts = ev.get("start")
        ends = ev.get("end")
        parsed: dict[str, datetime] = {}
        for kind, val in (("start", starts), ("end", ends)):
            if not val:
                continue
            tzid, d, t, _z = val
            try:
                parsed[kind] = datetime(
                    int(d[0:4]), int(d[4:6]), int(d[6:8]),
                    int(t[0:2]), int(t[2:4]), int(t[4:6]))
            except ValueError:
                issues.append(
                    f"ics: impossible date {d[0:4]}-{d[4:6]}-{d[6:8]} "
                    f"in DT{kind.upper()}")
        if "start" in parsed and "end" in parsed:
            if parsed["end"] < parsed["start"]:
                issues.append("ics: DTEND is before DTSTART")
        elif starts and ends:
            # Dates may be unparseable (e.g. 30 February) — the raw
            # YYYYMMDDTHHMMSS strings still order correctly.
            if (ends[1] + ends[2]) < (starts[1] + starts[2]):
                issues.append("ics: DTEND is before DTSTART")
        # Timezone vs the place named in the surrounding text.
        if starts and starts[0]:
            tzid = starts[0].lower()
            for hint_re, expected in _TZ_HINT_RES:
                hm = hint_re.search(context_text or "")
                if hm:
                    if tzid != expected:
                        issues.append(
                            f"ics: TZID {starts[0]} disagrees with "
                            f"{hm.group(0)!r} in the email text "
                            f"(expected {expected})")
                    break
    return issues


_WEEKDAYS = ["monday", "tuesday", "wednesday", "thursday", "friday",
             "saturday", "sunday"]
_TIME_RE = re.compile(r"\b(\d{1,2})(?::(\d{2}))?\s*(am|pm)\b", re.IGNORECASE)
_ISO_RE = re.compile(r"\b(20\d{2})-(\d{2})-(\d{2})[ T](\d{1,2}):(\d{2})\b")
_WEEKDAY_RE = re.compile(
    r"\b(monday|tuesday|wednesday|thursday|friday|saturday|sunday)\b",
    re.IGNORECASE)


def _next_weekday(base: datetime, weekday: int, hour: int, minute: int) -> datetime:
    days = (weekday - base.weekday()) % 7 or 7
    dt = (base + timedelta(days=days)).replace(
        hour=hour, minute=minute, second=0, microsecond=0)
    return dt


def parse_meeting_time(body: str, now: datetime | None = None) -> tuple[datetime, datetime]:
    """Return (start, end) datetimes (UTC). Default: 30-minute meeting."""
    now = now or datetime.now(timezone.utc)
    m = _ISO_RE.search(body)
    if m:
        y, mo, d, h, mi = (int(x) for x in m.groups())
        start = datetime(y, mo, d, h, mi, tzinfo=timezone.utc)
        return start, start + timedelta(minutes=30)
    wm = _WEEKDAY_RE.search(body)
    tm = _TIME_RE.search(body)
    if wm and tm:
        hour = int(tm.group(1))
        minute = int(tm.group(2) or 0)
        ampm = tm.group(3).lower()
        if ampm == "pm" and hour < 12:
            hour += 12
        if ampm == "am" and hour == 12:
            hour = 0
        start = _next_weekday(now, _WEEKDAYS.index(wm.group(1).lower()), hour, minute)
        return start, start + timedelta(minutes=30)
    # Fallback: next weekday 10:00 UTC.
    start = _next_weekday(now, 0, 10, 0) if now.weekday() >= 5 else \
        (now + timedelta(days=1)).replace(hour=10, minute=0, second=0, microsecond=0)
    if start <= now:
        start += timedelta(days=1)
    return start, start + timedelta(minutes=30)


def _fmt(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def build_ics(uid: str, summary: str, start: datetime, end: datetime,
              description: str = "", organizer: str = "") -> str:
    """Build an iCalendar VEVENT string."""
    lines = [
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        "PRODID:-//Atlas//Inbox Sentinel//EN",
        "BEGIN:VEVENT",
        f"UID:{uid}@inbox-sentinel",
        f"DTSTAMP:{_fmt(datetime.now(timezone.utc))}",
        f"DTSTART:{_fmt(start)}",
        f"DTEND:{_fmt(end)}",
        f"SUMMARY:{summary}",
    ]
    if organizer:
        lines.append(f"ORGANIZER;CN={organizer}:mailto:{organizer}")
    if description:
        safe = description.replace("\n", "\\n").replace(",", "\\,")[:500]
        lines.append(f"DESCRIPTION:{safe}")
    lines += ["END:VEVENT", "END:VCALENDAR"]
    return "\r\n".join(lines) + "\r\n"

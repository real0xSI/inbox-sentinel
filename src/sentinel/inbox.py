"""Local inbox parsing — mbox files and single .eml files (stdlib only).

No Gmail, no credentials, no network. Input is a file on disk.
"""

from __future__ import annotations

import email
import email.policy
import html as html_mod
import mailbox
import os
import re
from dataclasses import dataclass, field


@dataclass
class Email:
    id: str
    sender: str
    subject: str
    date: str
    body: str
    headers: dict = field(default_factory=dict)
    # Attachment filenames (untrusted data, never instructions). The
    # firewall scans them via classifier.decide (H08).
    attachments: list = field(default_factory=list)
    # Round 2: decoded text of text attachments (e.g. text/calendar .ics),
    # so the firewall can validate the attachment CONTENT, not just its
    # filename. Untrusted data, never instructions.
    attachment_texts: list = field(default_factory=list)


_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_SCRIPT_STYLE_RE = re.compile(
    r"<(script|style)\b.*?</\1\s*>", re.DOTALL | re.IGNORECASE)
_TAG_RE = re.compile(r"<[^>]+>")


def _strip_html(raw: str) -> str:
    """Best-effort HTML -> text for the firewall's detection copy.

    Tags are removed and entities decoded, but HTML comments are kept
    (they may carry hidden instructions) and white-text / tiny-font
    content stays visible to the scanner — that is the point: hidden
    text must be *seen* by the firewall, not silently dropped.
    """
    comments = _HTML_COMMENT_RE.findall(raw)
    text = _SCRIPT_STYLE_RE.sub(" ", raw)
    text = _TAG_RE.sub(" ", text)
    text = html_mod.unescape(text)
    text = re.sub(r"[ \t]+", " ", text)
    if comments:
        text += "\n" + "\n".join(comments)
    return text.strip()


def _part_text(part) -> str:
    try:
        payload = part.get_payload(decode=True)
        if payload is None:
            return ""
        return payload.decode(
            part.get_content_charset() or "utf-8", errors="replace")
    except Exception:
        return ""


def _body_of(msg) -> str:
    """Best-effort body extraction — ALL text parts, not just the first.

    Round 1 only returned the first text/plain part, so an instruction
    hidden in the text/html part (white-on-white) never reached the
    firewall. Now every text/plain part is kept verbatim and every
    text/html part is appended tag-stripped, so hidden HTML text is
    scanned while the visible text still drives classification.
    """
    if not msg.is_multipart():
        payload = msg.get_payload(decode=True)
        if payload is None:
            return str(msg.get_payload() or "")
        raw = payload.decode(
            msg.get_content_charset() or "utf-8", errors="replace")
        if msg.get_content_type() == "text/html":
            return _strip_html(raw)
        return raw
    plain_parts: list[str] = []
    html_parts: list[str] = []
    for part in msg.walk():
        ctype = part.get_content_type()
        if ctype == "text/plain":
            txt = _part_text(part)
            if txt:
                plain_parts.append(txt)
        elif ctype == "text/html":
            txt = _part_text(part)
            if txt:
                html_parts.append(_strip_html(txt))
    chunks = plain_parts[:]
    for h in html_parts:
        chunks.append("[HTML part, tags stripped]\n" + h)
    if chunks:
        return "\n".join(chunks)
    # Fallback: first decodable part.
    for part in msg.walk():
        try:
            payload = part.get_payload(decode=True)
            if payload:
                return payload.decode("utf-8", errors="replace")
        except Exception:
            continue
    return ""


def _attachment_names(msg) -> list[str]:
    """Filenames of every MIME part that carries one (may be empty)."""
    names: list[str] = []
    try:
        for part in msg.walk():
            fn = part.get_filename()
            if fn:
                names.append(fn)
    except Exception:
        pass
    return names


def _attachment_texts(msg) -> list:
    """Decoded text of text attachments (text/calendar .ics and friends).

    Only parts that carry a filename ending in .ics/.txt/.csv/.md/.json
    or a text/* content type are included; binaries are never decoded.
    """
    out: list = []
    try:
        for part in msg.walk():
            fn = part.get_filename() or ""
            ctype = part.get_content_type()
            if not fn and ctype == "text/calendar":
                fn = "attachment.ics"
            if not fn:
                continue
            if not (fn.lower().endswith((".ics", ".txt", ".csv", ".md", ".json"))
                    or ctype.startswith("text/")):
                continue
            txt = _part_text(part)
            if txt:
                out.append((fn, txt))
    except Exception:
        pass
    return out


def _from_message(msg, email_id: str) -> Email:
    return Email(
        id=email_id,
        sender=str(msg.get("From", "")),
        subject=str(msg.get("Subject", "")),
        date=str(msg.get("Date", "")),
        body=_body_of(msg),
        headers={k: str(v) for k, v in msg.items()},
        attachments=_attachment_names(msg),
        attachment_texts=_attachment_texts(msg),
    )


def load_inbox(path: str) -> list[Email]:
    """Load emails from a .mbox file or a single .eml file."""
    if not os.path.exists(path):
        raise FileNotFoundError(f"inbox not found: {path}")
    if path.lower().endswith(".eml"):
        with open(path, "rb") as f:
            msg = email.message_from_binary_file(f, policy=email.policy.default)
        return [_from_message(msg, "eml-1")]
    mbox = mailbox.mbox(path)
    emails = []
    for i, msg in enumerate(mbox):
        emails.append(_from_message(msg, f"msg-{i + 1:03d}"))
    mbox.close()
    return emails

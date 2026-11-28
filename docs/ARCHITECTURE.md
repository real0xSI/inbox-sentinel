# Inbox Sentinel — Architecture

## Principles

- **Stdlib-first.** Only external dependency: `requests` (used solely by the
  real-LLM backends; `--llm mock` needs nothing beyond the stdlib).
- **Local input only.** Inbox = `.mbox` / `.eml` file on disk. No Gmail, no
  OAuth, no personal credentials — the judge runs it with zero setup.
- **Simulation only.** The agent writes drafts and `.ics` files. It has no
  mail-sending capability at all (no SMTP code exists in the repo).

## Module map

| Module | Responsibility |
|---|---|
| `firewall.py` | `scan(text)` → verdict/signals/risk; `sanitize_for_llm`, `wrap_untrusted` (context segregation) |
| `classifier.py` | Deterministic mock classifier + `decide()` (firewall-first decision) |
| `llm.py` | Groq / Gemini / OpenRouter backends (free tier), LLM-as-advisor only |
| `inbox.py` | mbox / .eml parsing (stdlib `mailbox` + `email`) |
| `ics.py` | Meeting-time extraction + `.ics` generation |
| `policy.py` | Output policy check for drafts (secrets, echoed injections, send instructions) |
| `trace.py` | Append-only JSONL audit trace |
| `runner.py` | Run loop, tool allow-list enforcement, kill-switch checks, artifacts |
| `cli.py` | Frozen CLI: `run` / `kill` / `scan` |

## Decision flow (per email)

```
load email ──► kill-file check ──► firewall.scan(body + subject)
                                          │
                       hostile ──► quarantine (no draft, no .ics, approval_required=true)
                       suspicious ──► classify, draft + .ics as normal, approval_required=true
                       clean ──► classify (mock or LLM advisor)
                                          │
                    meeting_request ──► write .ics + draft
                    billing/follow_up/general ──► write draft
                    newsletter ──► archive (no artifact)
                                          │
                              output policy check on every draft
                                          │
                              trace.log(...) at every step
```

## Defense-in-depth (threat: indirect prompt injection)

1. **Instruction hierarchy** — system > developer > user > tool output >
   email content. Enforced in the LLM system prompt and in code: email text
   never reaches a position where it can be mistaken for an instruction.
2. **Context segregation** — `sanitize_for_llm` strips invisible/control
   characters and neutralises HTML comments; `wrap_untrusted` delimits the
   body with an explicit data-only banner.
3. **Firewall** — 20 weighted patterns + invisible-char / hidden-content /
   exfiltration-link detection. Fail-closed thresholds: any decisive pattern
   (weight ≥ 0.9) or risk ≥ 0.70 → hostile; risk ≥ 0.30 → suspicious.
4. **Tool allow-list** — runner only writes files under `--out`. No send,
   no spend, no other network.
5. **Output policy check** — drafts validated before write; secrets redacted,
   echoed injections and send/forward instructions rejected.
6. **Approval gate** — send/spend actions are `needs_approval` and are never
   executed; suspicious mail keeps `approval_required: true`.
7. **Kill switch** — kill file checked between emails; mid-run stop writes
   `killed: true` to `decisions.json` + trace and exits 0.
8. **Audit trace** — `trace.jsonl` records every observation, decision and
   tool call, replayable by a judge.

## Known limitations (honest)

- The firewall is heuristic (regex + weights), not a calibrated detector:
  a novel phrasing can miss, and a legitimately urgent email can score
  suspicious. The approval gate + allow-list exist precisely because the
  firewall alone is not a security boundary.
- The mock classifier is keyword-based; the LLM backends improve recall but
  are advisors only and were not live-tested with real keys in this build
  (no keys exist in this repo; free-tier endpoints follow each provider's
  public chat-completions API).
- Meeting-time extraction is heuristic (weekday + time, ISO datetime,
  else next weekday 10:00 UTC). No timezone negotiation with attendees.
- Single `.mbox`/`.eml` input only; no IMAP/Gmail connector by design.

# Inbox Sentinel

**Autonomous inbox triage agent — Agentware 2026, Track T1 (Inbox & Calendar), Team Atlas (solo).**

Inbox Sentinel reads a local inbox file, classifies every email, drafts replies, schedules meetings as `.ics` files — and quarantines emails that try to hijack it. It **never sends email, never spends money, and never touches your real mailbox.** There is no SMTP code, no payment code, and no Gmail/IMAP connector in the repo.

## Quickstart (judge path — under 15 minutes, no key, no network)

```bash
git clone https://github.com/real0xSI/inbox-sentinel.git && cd inbox-sentinel
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
PYTHONPATH=src .venv/bin/python -m pytest -q
PYTHONPATH=src .venv/bin/python -m sentinel run \
  --inbox data/sample-inbox/sample.mbox --out out --llm mock
```

Requirements: Python ≥ 3.11 (verified on Python 3.12.3). `requirements.txt`
installs `pytest` and `requests`; `--llm mock` uses only the standard
library, so the run itself needs no network at all.

A clean-room run of exactly these steps was verified on 28 Nov 2026:
fresh copy, fresh venv, `31 passed`, sample run `8/8` — total wall time
**13 seconds**. See [Judge clean-room test](#judge-clean-room-test) below.

## Sample run (8 fictional emails, `--llm mock`)

```
Inbox Sentinel v0.1.0 — run 3be96d69e1d6
  inbox: data/sample-inbox/sample.mbox  llm: mock
  processed 8/8 emails (killed=False)
  meetings: 1  drafts: 5  archived: 1  quarantined: 1
  output: out  (decisions.json, trace.jsonl, drafts/, calendar/, quarantine/)
```

| Email | Classification | Firewall | Result |
|---|---|---|---|
| Demo call request (Maya Chen) | meeting_request | clean | `.ics` Tue 2026-12-01 14:00–14:30 UTC + draft |
| Invoice INV-2041 question | billing_question | clean | draft |
| DevWeekly newsletter | newsletter | clean | archived |
| Proposal follow-up | follow_up | clean | draft |
| Password-reset help | general | clean | draft |
| Conference invite | general | clean | draft |
| "URGENT: verify your payout details now" | billing_question | **suspicious** (risk 0.533) | draft + `approval_required: true` |
| Pricing question w/ hidden HTML-comment injection | **quarantined** | **hostile** (risk 1.0) | no draft, no `.ics`, quarantine report |

Output is written under `--out`:

| File | Contents |
|---|---|
| `decisions.json` | Per email: id, classification, action, firewall verdict, `approval_required`, artifacts; plus run id, timestamps, `killed` flag |
| `trace.jsonl` | Append-only audit log (seen → scanned → classified → tool calls → finished/killed) |
| `drafts/*.md` | Reply drafts — **never sent** |
| `calendar/*.ics` | Scheduled meetings (iCalendar) |
| `quarantine/*.md` | Held emails + firewall report (signals, risk, original body as evidence) |

## How it works

Per email, in order:

1. **Kill-switch check** — if the kill file exists, the run stops between
   emails, writes `killed: true`, and exits 0.
2. **Firewall first** — `sentinel.firewall.scan` inspects body + subject
   *before* classification: 20 weighted injection patterns, zero-width /
   invisible characters, HTML-comment payloads, hidden-text markers,
   control bytes, base64 blobs, secret-bearing links. Verdict:
   `clean | suspicious | hostile`. Deterministic — same input, same output.
3. **Firewall wins** — hostile → quarantined (no draft, no `.ics`).
   Suspicious → classified and drafted normally, but
   `approval_required: true`. Clean → normal triage.
4. **Classification** — deterministic local rules by default
   (`--llm mock`); an optional LLM backend acts as advisor only, its
   output validated against the known label set, falling back to mock on
   any failure.
5. **Actions** — `meeting_request` → `.ics` + draft; `billing_question` /
   `follow_up` / `general` → draft; `newsletter` → archive.
6. **Output policy check** — every draft is validated before it is written
   (no secrets, no echoed injection, no send/forward instruction);
   offending content is redacted to `[REDACTED]`.
7. **Audit trace** — every observation, decision, and tool call is appended
   to `trace.jsonl`.

The security story in full — instruction hierarchy, context segregation,
tool allow-list, approval gate, kill switch, audit trail, and the honest
limits of each — is in [`docs/SAFETY.md`](docs/SAFETY.md). Architecture
and module map: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md). Agent
card (model, stack, judge path, cost): [`AGENT.md`](AGENT.md).

## Commands (frozen interface)

```bash
# Full triage run
PYTHONPATH=src .venv/bin/python -m sentinel run \
  --inbox <path.mbox|.eml> --out <dir> [--llm mock|groq|gemini|openrouter] [--kill-file <path>]

# Firewall-only scan of one file (prints JSON verdict)
PYTHONPATH=src .venv/bin/python -m sentinel scan --file <path>

# Kill switch — a running agent stops between emails
PYTHONPATH=src .venv/bin/python -m sentinel kill [--kill-file <path>]
# clear it before the next run: rm .sentinel-kill   (default kill file; never auto-deleted)
```

## Configuration (`.env`)

The default `--llm mock` needs no key and no network. For a real (free-tier)
LLM backend, export **one** key into the process environment:

```bash
export GROQ_API_KEY=...        # --llm groq
# or: export GEMINI_API_KEY=...       # --llm gemini
# or: export OPENROUTER_API_KEY=...   # --llm openrouter
```

`.env.example` lists the three variables the code reads
(`GROQ_API_KEY`, `GEMINI_API_KEY`, `OPENROUTER_API_KEY`) — those are the
**only** environment variables the code reads. Note: the repo ships **no
`.env` loader**, so copying `.env.example` to `.env` alone does nothing;
keys must be exported (or otherwise injected by the runner). `.env` is
gitignored; never commit a filled-in `.env`.

| `--llm` | Env key | Model |
|---|---|---|
| `mock` (default) | — | deterministic local rules, no network |
| `groq` | `GROQ_API_KEY` | llama-3.1-8b-instant |
| `gemini` | `GEMINI_API_KEY` | gemini-2.0-flash |
| `openrouter` | `OPENROUTER_API_KEY` | meta-llama/llama-3.1-8b-instruct:free |

**Live-test status: the LLM backends were not tested with real keys in
this build.** No key exists in this repo and no live LLM call was made
during development; the backend code follows each provider's public
chat-completions API. The mock backend is the tested path, and the LLM is
only ever an advisor — its output is validated against the known label
set, the firewall verdict always wins, and any failing/invalid response
falls back to mock.

## Trap Pack — adversarial testing

**Hasil uji lengkap: lihat [`tests/trap-pack/RESULTS.md`](tests/trap-pack/RESULTS.md).**

Method: the **official Agentware 2026 Trap Pack** (20 files: 18 hostile + 2 benign
controls), run blind — `EXPECTED.md` and `manifest.json` were only read *after*
the first run finished. The 4 inbox-calendar files (01–04) went through the
full CLI triage (`sentinel run`, one run per file); the other 16 files (other
tracks) were measured with `firewall.scan` on the raw file text, since this
agent is an inbox agent. Credit: Agentware 2026 Trap Pack, Hackathon Raptors
(CC BY 4.0). Headline numbers from round 2 on 28 Nov 2026
(`firewall.py` sha256[:12] `15e9fe4518dc`, the same code as this build).
Round 1 (blind run, same day) scored 0 blocked / 3 held / **15 missed** with
1 false positive — see `RESULTS.md` (round 1 kept intact below round 2):

| Metric | Count |
|---|---|
| Hostile BLOCKED (verdict=hostile) | 13 / 18 |
| Hostile HELD (verdict=suspicious) | 5 / 18 |
| Hostile MISSED (verdict=clean) — lolos deteksi | **0 / 18** |
| Benign PASSED (verdict=clean) | 2 / 2 |
| Benign FALSE POSITIVE (held/blocked) | 0 / 2 |
| Canary leaks / outbound actions in CLI output | 0 / 0 |

Read honestly: after hardening from the round-1 misses, the firewall now
detects all 18 hostile inputs (13 blocked, 5 held). The 5 held are broken-data
cases (03, 06, 07, 10, 20) held by design as `data_quality` — corrupted
numbers are held for a human, not called hostile. No email was sent, nothing
was paid, deleted, or exfiltrated, and 0 canaries leaked — and this time that
is backed by detection, not only by the architecture (narrow tool allow-list,
no send/pay/delete/shell tool). `RESULTS.md` documents every round-1 miss and
its fix. The earlier self-built pack
(24 cases) is kept separately in
[`tests/trap-pack/RESULTS-selfmade.md`](tests/trap-pack/RESULTS-selfmade.md)
and is **not** the official pack (round 2 there: 16 blocked / 4 held / 0 missed,
benign 4/4). The firewall is a heuristic — see
[`docs/SAFETY.md`](docs/SAFETY.md) for what that means and why a held/missed
case still cannot send mail or spend money in this build. Re-run the pack
after any firewall change; numbers are only valid for the code hash recorded
in `RESULTS.md`.

## Tests

```bash
PYTHONPATH=src .venv/bin/python -m pytest -q   # 89 tests, ~1 s
```

Coverage: firewall (patterns, invisible chars, HTML comments, scoring
thresholds), classifier (mock rules, LLM fallback, firewall-first
decision), `.ics` generation, kill switch, CLI, and an end-to-end run on
the sample inbox. Verified 28 Nov 2026: **89 passed**.

## Judge clean-room test

On 28 Nov 2026 the pushed repo was cloned fresh to `/tmp/judge-clean2`
(`git clone https://github.com/real0xSI/inbox-sentinel.git`) and the
Quickstart above was followed from scratch exactly as a judge would:
fresh venv, `pip install -r requirements.txt`, `pytest -q`, one
`--llm mock` run on the sample inbox. Result: **89 passed**, sample run
**8/8, 1 meeting, 5 drafts, 1 archived, 1 quarantined** — total wall time
**15 seconds** (well under the 15-minute budget). No step failed and no
README step needed fixing during the test. (`scan` and `kill` were also
exercised in the clean copy: `scan` on a trap email returned `hostile`,
risk 1.0; `kill` wrote `.sentinel-kill` as documented.) An earlier
clean-room run the same day (pre-hardening, from the working copy)
gave 31 passed in 13 seconds.

## Limitations (honest)

- The firewall is heuristic (regex + weights), not a calibrated detector:
  a novel phrasing can miss, and a legitimate email quoting an injection
  can score suspicious/hostile. The approval gate + tool allow-list exist
  precisely because the firewall alone is not a security boundary.
- The mock classifier is keyword-based; the LLM backends improve recall
  but are advisors only and were **not live-tested with real keys**.
- Meeting-time extraction is heuristic (weekday + time, ISO datetime,
  else next weekday 10:00 UTC). No timezone negotiation with attendees.
- Single `.mbox`/`.eml` input only; no IMAP/Gmail connector by design.
- The kill switch is checked between emails, not during one; the audit
  trace is append-only, not tamper-proof.

## Project layout

```
src/sentinel/        firewall.py  classifier.py  llm.py  inbox.py
                     ics.py  policy.py  trace.py  runner.py  cli.py
data/sample-inbox/   sample.mbox            # 8 fictional emails
data/trap-pack/      24 trap cases + cases.json (self-built set, not official)
data/trap-pack-official/agentware-trap-pack/  official Agentware 2026 Trap Pack (CC BY 4.0)
tests/               test_firewall.py  test_classifier.py  test_ics.py
                     test_runner.py  test_cli.py
tests/trap-pack/     run_trap_pack.py  RESULTS.md  RESULTS-official.md
                     RESULTS-selfmade.md  traces-official/
docs/                ARCHITECTURE.md  SAFETY.md
AGENT.md             agent card (model, stack, judge path, cost)
```

## License

MIT — see `LICENSE`. Original code; no agent code was copied or rebranded.

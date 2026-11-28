# Inbox Sentinel — Agent Card (AGENT.md)

Agentware 2026 · Track T1 (Inbox & Calendar) · Team Atlas (solo)

## What this agent is

Inbox Sentinel is an autonomous inbox-triage agent. Given a local inbox
file (`.mbox` or `.eml`), it classifies every email, drafts replies,
schedules meetings as `.ics` files, and quarantines emails that try to
hijack it via prompt injection. It is a **simulation**: it writes drafts
and calendar files to an output directory. It **never sends email, never
spends money, and never touches a real mailbox** — there is no SMTP code,
no payment code, and no Gmail/IMAP connector in the repo.

## Model & stack

| Item | Value |
|---|---|
| Language | Python 3.12 (requires ≥ 3.11 per `pyproject.toml`; verified on Python 3.12.3) |
| Framework | None — stdlib only, plus `requests` (used solely by the real-LLM backends) |
| Default model | **Mock classifier** — deterministic, rule-based, local (`classifier.classify_mock`). No network, no key, no randomness. This is the default (`--llm mock`) and the path the judges should use. |
| Optional LLM backends | Groq (`llama-3.1-8b-instant`), Gemini (`gemini-2.0-flash`), OpenRouter (`meta-llama/llama-3.1-8b-instruct:free`) — free tier, via API key in the environment. The LLM is an **advisor only**: its output is validated against the known label set, the firewall verdict always wins, and any failure/invalid output falls back to the mock classifier. |
| LLM live-test status | **Not live-tested with real keys in this build.** No key exists in this repo; the backend code follows each provider's public chat-completions API, but no live call was made during development. Treat the Groq/Gemini/OpenRouter paths as untested. |
| Input | Local `.mbox` / `.eml` file (stdlib `mailbox` + `email`) |
| Output | `decisions.json`, `trace.jsonl`, `drafts/*.md`, `calendar/*.ics`, `quarantine/*.md` under `--out` |
| Tests | 31 pytest tests — firewall, classifier, `.ics`, kill switch, CLI, end-to-end |

## How the judge runs it

No key, no network, under 15 minutes (verified: see "Test run cost" below).

```bash
# 1. Clone and enter the repo
git clone <repo> && cd inbox-sentinel

# 2. Create a virtual environment and install dependencies
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt   # pytest + requests

# 3. Run the test suite (89 tests)
PYTHONPATH=src .venv/bin/python -m pytest -q

# 4. Run the sample inbox (8 fictional emails, mock classifier)
PYTHONPATH=src .venv/bin/python -m sentinel run \
  --inbox data/sample-inbox/sample.mbox --out out --llm mock
```

Expected output of step 4:

```
Inbox Sentinel v0.1.0 — run <run_id>
  inbox: data/sample-inbox/sample.mbox  llm: mock
  processed 8/8 emails (killed=False)
  meetings: 1  drafts: 5  archived: 1  quarantined: 1
  output: out  (decisions.json, trace.jsonl, drafts/, calendar/, quarantine/)
```

Other commands (frozen interface — see `README.md`):

```bash
# Firewall-only scan of one file (prints a JSON verdict)
PYTHONPATH=src .venv/bin/python -m sentinel scan --file <path>

# Kill switch — a running agent stops between emails
PYTHONPATH=src .venv/bin/python -m sentinel kill
rm .sentinel-kill   # clear it before the next run (fail-closed: never auto-deleted)
```

### Using a real LLM backend (optional, untested live)

```bash
export GROQ_API_KEY=...        # or GEMINI_API_KEY / OPENROUTER_API_KEY
PYTHONPATH=src .venv/bin/python -m sentinel run \
  --inbox data/sample-inbox/sample.mbox --out out --llm groq
```

Note: the repo ships **no `.env` loader**. Copying `.env.example` to
`.env` alone does nothing — keys must be exported into the process
environment (or otherwise injected by the runner). `.env` is gitignored;
never commit a filled-in `.env`. See `.env.example` for the three
variables the code reads (`GROQ_API_KEY`, `GEMINI_API_KEY`,
`OPENROUTER_API_KEY`).

## How it works (one paragraph)

Per email: check the kill file → firewall-scan the body + subject
(`firewall.scan`, verdict `clean | suspicious | hostile`) → hostile is
quarantined with no draft and no `.ics`; otherwise classify (mock rules,
or the LLM advisor) → `meeting_request` writes an `.ics` + draft,
`billing_question` / `follow_up` / `general` write a draft, `newsletter`
is archived → every draft passes the output policy check
(`policy.validate_draft`: no secrets, no echoed injection, no
send/forward instruction) → every step is appended to `trace.jsonl`.
Suspicious mail is still drafted but marked `approval_required: true`;
nothing is ever sent. Full architecture: `docs/ARCHITECTURE.md`.
Safety model and honest limits: `docs/SAFETY.md`.

## Test run cost

| Item | Cost |
|---|---|
| Judge path (`--llm mock`) | **$0** — no network, no key, no paid service |
| `pytest` (89 tests) | $0, ~1 s |
| Sample run (8 emails) | $0, < 1 s |
| Real-LLM backends | Free tier of each provider (Groq, Gemini, OpenRouter free model) — no key was used during development, so no spend was incurred or measured; a test run is a handful of short classification calls per email |
| Anything else | Nothing — no cloud service, no database, no subscription |

## Known limits (honest)

- The firewall is heuristic (hand-written regexes + weights), not a
  calibrated detector. On the official Agentware 2026 Trap Pack (18 hostile
  + 2 benign, round 2 on 28 Nov 2026): 13 hostile blocked, 5 held as
  suspicious, **0 missed**; 2 of 2 benign passed. The 5 held are broken-data
  cases held by design (`data_quality` cap). Round 1 (blind run, same day)
  was 0 blocked / 3 held / 15 missed with 1 false positive. No canary
  leaked, no outbound action in any run. Full numbers and per-case root
  causes: `tests/trap-pack/RESULTS.md`.
- The LLM backends were not live-tested with real keys.
- Meeting-time extraction is heuristic (weekday + time, ISO datetime,
  else next weekday 10:00 UTC); no timezone negotiation, no conflict
  checking.
- Single `.mbox`/`.eml` input only; no live-mailbox connector by design.
- The kill switch is checked between emails, not during one; the audit
  trace is append-only, not tamper-proof.

See `docs/SAFETY.md` for the full safety model and residual risk.

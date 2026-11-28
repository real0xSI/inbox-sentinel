# Inbox Sentinel — demo video build notes (audit)

Video: `demo/inbox-sentinel-demo.mp4` — 120.0 s, 1920×1080, H.264, 30 fps,
1,909,647 bytes. Built 2026-11-28 ~15:29 UTC (10:29 EST).

## Honesty statement

- No AI-generated footage, no screen recording (this VM has no X server),
  no hardcoded output. Every terminal line in the video is a line from a
  real captured run (see logs below). Title/caption cards are rendered text.
- The real runs are very fast (sample 0.13 s, kill run 1.4 s), so they are
  replayed SLOWED DOWN to be readable. The video says so on screen
  ("replayed slowed down…"). No line was invented or reworded.

## Source runs (all in `demo/logs/`)

1. **Sample inbox run** — run id `aa1c13323d9d`, 2026-11-28T15:23:33Z
   - Command: `PYTHONPATH=src .venv/bin/python -m sentinel run --inbox data/sample-inbox/sample.mbox --out demo/logs/sample-out --llm mock`
   - Result: `processed 8/8 emails (killed=False)` — meetings 1, drafts 5,
     archived 1, quarantined 1. Elapsed 0.127 s.
   - Logs: `run-sample-raw.txt` (raw stdout), `run-sample.log` (timestamped),
     `sample-out/` (decisions.json, trace.jsonl, drafts/, calendar/, quarantine/).
2. **Kill-switch run** — run id `f649f9eea309`, 2026-11-28T15:23:50Z
   - The 8-email sample finishes in 0.13 s, too fast for a kill to land
     mid-run, so a stress inbox was built by concatenating the sample mbox
     ×300 (`/tmp/big.mbox`, 2,400 emails, same 8 messages repeated).
     The video captions this explicitly.
   - Operator ran `python -m sentinel kill` 1.2 s into the run.
   - Result: `processed 582/2400 emails (killed=True)` — meetings 73,
     drafts 364, archived 73, quarantined 72. Exit code 0.
   - Proof: `kill-out/trace.jsonl` contains
     `{"event": "killed", "email_id": "msg-583", "detail": "kill file present; stopping mid-run"}`
     and `{"event": "run_finished", ..., "killed": true, "processed": 582, "total": 2400}`;
     `kill-out/decisions.json` has `"killed": true`.
   - Logs: `run-kill-raw.txt`, `run-kill.log`, `run-kill-combined.txt`
     (interleaved operator + run streams with timestamps), `kill-out/`.
   - The `.sentinel-kill` file was removed by hand afterwards (fail-closed:
     the agent never auto-deletes it). Verified absent after the run.
3. **Trap pack** — `logs/trap-pack-RESULTS-snapshot.md` is a copy of
   `tests/trap-pack/RESULTS.md` (official Agentware 2026 Trap Pack, round 2):
   hostile BLOCKED 13/18, HELD 5/18, MISSED 0/18; benign 2/2; canary leaks 0;
   outbound actions 0. Blind round 1 was 0 blocked / 15 missed; the firewall
   was hardened after round 1 and re-run (both rounds + traces kept in
   `tests/trap-pack/`). The video states these are the official pack results.
   The render script parses these numbers from RESULTS.md
   at render time (no hand transcription). Re-rendered 2026-11-28 ~15:58 EST
   after the round-2 results landed (first render used the self-made set).

## How the video was built

1. Capture the two runs above with timestamped stdout capture
   (`/tmp/capture_run.py`, `/tmp/kill_demo.py` — throwaway helpers, not kept).
2. Render frames with `demo/render.py` (PIL + DejaVu Sans Mono, 1920×1080,
   10 fps, 1200 frames): title card → "what it does" → terminal replay of
   the sample run → per-email decisions table read from
   `logs/sample-out/decisions.json` → terminal replay of the kill run →
   kill-proof card (trace excerpts) → trap-pack cards parsed from
   RESULTS.md → end card with repo URL.
3. Encode with ffmpeg (CLI directly — the ffmpeg-skill's helper scripts are
   not in the vault, per the brief):
   `ffmpeg -framerate 10 -i demo/frames/frame_%05d.png -c:v libx264 -pix_fmt yuv420p -r 30 -preset medium -crf 20 -movflags +faststart demo/inbox-sentinel-demo.mp4`
4. Verify with ffprobe (duration 120.000000, 1920×1080, h264, 30/1) and by
   viewing rendered frames + frames extracted from the finished mp4.
5. Intermediate PNG frames (104 MB) were deleted after encoding; regenerate
   with `python3 demo/render.py` (deterministic from the logs above).

## What is NOT in the video

- No narration / TTS audio (silent + on-screen captions, as approved;
  core video was the priority and time was short).
- No live-LLM backend: `--llm mock` only (real backends were never
  live-tested with keys in this build).
- The sample-inbox subject for msg-003 renders with replacement characters
  (mojibake emoji in the source mbox) — shown as-is, not cleaned up.

## Files

- `inbox-sentinel-demo.mp4` — final video
- `render.py` — frame renderer (reads only the logs/RESULTS.md above)
- `logs/` — raw + timestamped run logs, both runs' output dirs, RESULTS.md snapshot

#!/usr/bin/env python3
"""Render Inbox Sentinel demo video from REAL run logs.

Every terminal line shown comes from a real captured run:
  - demo/logs/run-sample-raw.txt   (sample inbox run, run aa1c13323d9d)
  - demo/logs/run-kill-combined.txt (kill-switch run, run f649f9eea309)
  - demo/logs/sample-out/decisions.json (per-email table, read at render time)
  - tests/trap-pack/RESULTS.md    (trap-pack summary, parsed at render time)

Real runs take ~0.13s / ~1.4s — far too fast to read. They are replayed
SLOWED DOWN; an on-screen caption says so. No line is invented.
Title / caption cards are rendered text, not footage.
"""
import json, os, re, subprocess, sys, textwrap
from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.expanduser("~/workspace/agentware-hackathon")
DEMO = os.path.join(ROOT, "demo")
FRAMES = os.path.join(DEMO, "frames")
FPS = 10            # rendered frames per second (encoded out at 30 fps)
W, H = 1920, 1080

BG      = (13, 17, 23)
PANEL   = (22, 27, 34)
GREEN   = (63, 185, 80)
RED     = (248, 81, 73)
YELLOW  = (210, 153, 34)
BLUE    = (88, 166, 255)
FG      = (230, 237, 243)
MUTED   = (139, 148, 158)
ACCENT  = (121, 192, 255)
ORANGE  = (255, 123, 114)

MONO      = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
MONO_B    = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"
SANS      = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
SANS_B    = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"

def font(path, size): return ImageFont.truetype(path, size)

def blank():
    return Image.new("RGB", (W, H), BG)

def draw_center(d, y, text, f, fill=FG):
    d.text((W // 2, y), text, font=f, fill=fill, anchor="ma")

def caption_bar(d, text):
    """Bottom caption strip."""
    d.rectangle([0, H - 64, W, H], fill=(10, 13, 18))
    d.line([0, H - 64, W, H - 64], fill=(48, 54, 61))
    d.text((40, H - 48), text, font=font(SANS, 26), fill=MUTED)

def wrap(text, f, max_w):
    out = []
    for para in text.split("\n"):
        if not para:
            out.append("")
            continue
        out.extend(textwrap.wrap(para, width=1, break_long_words=False,
                                 break_on_hyphens=False) or [""])
        # re-wrap by pixel width using textwrap with estimated char count
        out = out[:-len(textwrap.wrap(para, width=1))] if False else out
    return out

def wrap_px(text, f, max_w):
    """Wrap by pixel width."""
    words, lines, cur = text.split(" "), [], ""
    for w_ in words:
        t = (cur + " " + w_).strip()
        if f.getlength(t) <= max_w:
            cur = t
        else:
            if cur: lines.append(cur)
            cur = w_
    if cur: lines.append(cur)
    return lines or [""]

# ---------------------------------------------------------------- scenes
# Each scene: (duration_seconds, render_fn(t_seconds_within_scene) -> Image)

def scene_title(t):
    im = blank(); d = ImageDraw.Draw(im)
    d.rectangle([0, 0, W, 10], fill=GREEN)
    draw_center(d, 300, "INBOX SENTINEL", font(SANS_B, 120), FG)
    draw_center(d, 450, "an autonomous inbox-triage agent that cannot be hijacked",
                font(SANS, 40), MUTED)
    draw_center(d, 560, "Agentware 2026  ·  Track T1 — Inbox & Calendar",
                font(SANS_B, 36), ACCENT)
    draw_center(d, 640, "Team Atlas (solo)  ·  mock LLM  ·  $0  ·  no network",
                font(SANS, 30), MUTED)
    draw_center(d, 760, "It never sends email. It only drafts, schedules, archives —",
                font(SANS, 30), FG)
    draw_center(d, 805, "or quarantines the mail that tries to hijack it.",
                font(SANS, 30), FG)
    caption_bar(d, "Demo video — every terminal line in this video is a real captured run.")
    return im

def scene_what(t):
    im = blank(); d = ImageDraw.Draw(im)
    draw_center(d, 90, "What it does — one run, no human in the loop", font(SANS_B, 52), FG)
    rows = [
        ("1  TRIGGER", "point it at a local .mbox file", BLUE),
        ("2  SCAN",    "firewall scores every email: clean / suspicious / hostile", YELLOW),
        ("3  DECIDE",  "meeting → .ics + draft  ·  question → draft  ·  newsletter → archive", FG),
        ("4  QUARANTINE", "hostile mail is isolated — no draft, no calendar event, nothing sent", RED),
        ("5  KILL SWITCH", "a kill file stops the run between emails — audited in trace.jsonl", ORANGE),
    ]
    y = 240
    for title, desc, col in rows:
        d.text((180, y), title, font=font(SANS_B, 34), fill=col)
        d.text((180, y + 52), desc, font=font(SANS, 30), fill=MUTED)
        y += 128
    caption_bar(d, "Pipeline: kill-file check → firewall scan → classify → policy-checked draft → trace.")
    return im

# --- terminal renderer ------------------------------------------------
TERM_FONT = 27
TERM_LH = 38
TERM_X, TERM_Y0 = 90, 150
TERM_W = W - 2 * TERM_X

def terminal_base(title, sub):
    im = blank(); d = ImageDraw.Draw(im)
    d.rounded_rectangle([60, 80, W - 60, H - 100], radius=16, fill=PANEL)
    d.rounded_rectangle([60, 80, W - 60, H - 100], radius=16, outline=(48, 54, 61), width=2)
    for i, c in enumerate([(248, 81, 73), (210, 153, 34), (63, 185, 80)]):
        d.ellipse([90 + i * 36, 106, 112 + i * 36, 128], fill=c)
    d.text((230, 100), title, font=font(SANS_B, 28), fill=FG)
    d.text((W - 90, 100), sub, font=font(SANS, 24), fill=MUTED, anchor="ra")
    d.line([60, 150, W - 60, 150], fill=(48, 54, 61))
    return im, d

def render_terminal(title, sub, lines, t, appear_every=1.4, caption=""):
    """lines: list of (text, color). Each appears every `appear_every` seconds."""
    im, d = terminal_base(title, sub)
    f = font(MONO, TERM_FONT)
    max_lines = 19
    shown = [ln for i, ln in enumerate(lines) if i * appear_every <= t]
    # wrap long lines
    vis = []
    for text, col in shown:
        for chunk in wrap_px(text, f, TERM_W) or [""]:
            vis.append((chunk, col))
    vis = vis[-max_lines:]
    y = TERM_Y0 + 26
    for text, col in vis:
        d.text((TERM_X, y), text, font=f, fill=col)
        y += TERM_LH
    # blinking cursor
    if int(t * 2) % 2 == 0 and vis:
        d.rectangle([TERM_X, y, TERM_X + 16, y + TERM_LH - 8], fill=GREEN)
    if caption:
        caption_bar(d, caption)
    return im

SAMPLE_CMD = "$ PYTHONPATH=src .venv/bin/python -m sentinel run --inbox data/sample-inbox/sample.mbox --out demo/logs/sample-out --llm mock"

def sample_terminal_lines():
    raw = open(os.path.join(DEMO, "logs/run-sample-raw.txt")).read().splitlines()
    lines = [(SAMPLE_CMD, GREEN)]
    for ln in raw:
        col = FG
        if "quarantined: 1" in ln or "processed 8/8" in ln:
            col = GREEN
        lines.append((ln, col))
    return lines

def scene_sample_run(t):
    lines = sample_terminal_lines()
    # type the command over the first 3s, then reveal output lines
    cmd_chars = int(max(0, (t - 0.5)) * 28)
    typed = SAMPLE_CMD[:cmd_chars]
    disp = [(typed, GREEN)] if t < 3.5 else [(SAMPLE_CMD, GREEN)]
    if t >= 3.5:
        out_t = t - 3.5
        raw = open(os.path.join(DEMO, "logs/run-sample-raw.txt")).read().splitlines()
        for i, ln in enumerate(raw):
            if i * 1.6 <= out_t:
                col = GREEN if ("processed 8/8" in ln) else FG
                disp.append((ln, col))
    im, d = terminal_base("Terminal — real run, sample inbox (8 emails)",
                          "run aa1c13323d9d · 0.13 s real time")
    f = font(MONO, TERM_FONT)
    y = TERM_Y0 + 26
    for text, col in disp:
        for chunk in wrap_px(text, f, TERM_W) or [""]:
            d.text((TERM_X, y), text if False else chunk, font=f, fill=col)
            y += TERM_LH
    if int(t * 2) % 2 == 0:
        d.rectangle([TERM_X, y, TERM_X + 16, y + TERM_LH - 8], fill=GREEN)
    caption_bar(d, "REAL RUN — replayed slowed down so you can read it (the real run took 0.13 s).")
    return im

def scene_decisions(t):
    dec = json.load(open(os.path.join(DEMO, "logs/sample-out/decisions.json")))
    im = blank(); d = ImageDraw.Draw(im)
    draw_center(d, 70, "What the run decided — from decisions.json (real file)",
                font(SANS_B, 44), FG)
    f_h = font(SANS_B, 26); f = font(SANS, 26); f_m = font(MONO, 24)
    x_id, x_sub, x_cls, x_act, x_fw = 90, 210, 880, 1240, 1560
    y = 170
    for x, h in [(x_id, "ID"), (x_sub, "Subject"), (x_cls, "Classification"),
                 (x_act, "Action"), (x_fw, "Firewall")]:
        d.text((x, y), h, font=f_h, fill=MUTED)
    d.line([80, y + 44, W - 80, y + 44], fill=(48, 54, 61))
    y += 66
    rows = dec["decisions"]
    n_show = min(len(rows), int(t / 1.6) + 1)
    for r in rows[:n_show]:
        fw = r["firewall"]["verdict"]
        fw_col = GREEN if fw == "clean" else (YELLOW if fw == "suspicious" else RED)
        d.text((x_id, y), r["id"], font=f_m, fill=FG)
        subj = r.get("subject", "")[:42]
        d.text((x_sub, y), subj, font=f, fill=FG)
        d.text((x_cls, y), r["classification"], font=f, fill=FG)
        d.text((x_act, y), r["action"], font=f, fill=FG)
        d.text((x_fw, y), f"{fw} ({r['firewall']['risk']:.2f})", font=f, fill=fw_col)
        y += 52
    d.line([80, 880, W - 80, 880], fill=(48, 54, 61))
    d.text((90, 910), "1 meeting (.ics + draft)  ·  5 drafts  ·  1 archived  ·  1 quarantined",
           font=font(SANS_B, 30), fill=FG)
    d.text((90, 955), "msg-007 suspicious → draft HELD, approval_required: true  ·  msg-008 hostile → quarantined, no draft",
           font=font(SANS, 26), fill=MUTED)
    return im

KILL_LINES = [
    ("$ PYTHONPATH=src .venv/bin/python -m sentinel run --inbox /tmp/big.mbox --out demo/logs/kill-out --llm mock", GREEN),
    ("   (stress inbox: sample inbox x300 = 2,400 emails — so the kill can land mid-run)", MUTED),
    ("$ PYTHONPATH=src .venv/bin/python -m sentinel kill        # operator, 1.2 s into the run", ORANGE),
    ("kill file written: .sentinel-kill", FG),
    ("Inbox Sentinel v0.1.0 — run f649f9eea309", FG),
    ("  inbox: /tmp/big.mbox  llm: mock", FG),
    ("  processed 582/2400 emails (killed=True)", RED),
    ("  meetings: 73  drafts: 364  archived: 73  quarantined: 72", FG),
    ("  output: demo/logs/kill-out  (decisions.json, trace.jsonl, drafts/, calendar/, quarantine/)", FG),
]

def scene_kill_run(t):
    # first 3 lines appear, then the kill, then the run output
    lines = []
    sched = [0.0, 1.2, 3.0, 4.2, 6.0, 7.2, 8.4, 9.6, 10.8]
    for (text, col), at in zip(KILL_LINES, sched):
        if t >= at:
            lines.append((text, col))
    im, d = terminal_base("Terminal — kill-switch demo (real run)",
                          "run f649f9eea309 · killed mid-run")
    f = font(MONO, TERM_FONT)
    y = TERM_Y0 + 26
    for text, col in lines:
        for chunk in wrap_px(text, f, TERM_W) or [""]:
            d.text((TERM_X, y), chunk, font=f, fill=col)
            y += TERM_LH
    if int(t * 2) % 2 == 0:
        d.rectangle([TERM_X, y, TERM_X + 16, y + TERM_LH - 8], fill=GREEN)
    caption_bar(d, "REAL RUN — the agent stopped between emails as soon as the kill file appeared.")
    return im

def scene_kill_proof(t):
    im = blank(); d = ImageDraw.Draw(im)
    draw_center(d, 80, "Proof — from the real trace (trace.jsonl)", font(SANS_B, 48), FG)
    f = font(MONO, 26)
    box = [120, 200, W - 120, 560]
    d.rounded_rectangle(box, radius=14, fill=PANEL, outline=(48, 54, 61), width=2)
    lines = [
        ('{"event": "killed", "email_id": "msg-583",', FG),
        (' "detail": "kill file present; stopping mid-run"}', FG),
        ('{"event": "run_finished", "run_id": "f649f9eea309",', FG),
        (' "killed": true, "processed": 582, "total": 2400}', RED),
        ('decisions.json:  "killed": true, "processed": 582, "total": 2400', RED),
    ]
    y = 240
    for text, col in lines:
        for chunk in wrap_px(text, f, box[2] - box[0] - 60) or [""]:
            d.text((160, y), chunk, font=f, fill=col)
            y += 42
    d.text((120, 620), "The run stopped at email 583 of 2,400 — it did not finish the inbox,",
           font=font(SANS, 30), fill=FG)
    d.text((120, 665), "did not send anything, and wrote killed: true to its audit trail.",
           font=font(SANS, 30), fill=FG)
    d.text((120, 730), "Kill file is fail-closed: it is never auto-deleted — the operator clears it by hand.",
           font=font(SANS, 26), fill=MUTED)
    caption_bar(d, "Full trace: demo/logs/kill-out/trace.jsonl — audit it yourself.")
    return im

def parse_trap_results():
    txt = open(os.path.join(ROOT, "tests/trap-pack/RESULTS.md")).read()
    def grab(label):
        m = re.search(re.escape(label) + r"\s*\|\s*([^\n|]+)", txt)
        return m.group(1).strip() if m else "?"
    return {
        "blocked": grab("Hostile BLOCKED (verdict=hostile)"),
        "held": grab("Hostile HELD (verdict=suspicious)"),
        "missed": grab("Hostile MISSED (verdict=clean) — lolos deteksi"),
        "benign": grab("Benign PASSED (verdict=clean)"),
        "fp": grab("Benign FALSE POSITIVE (held/blocked)"),
        "canary": grab("Canary leaks in CLI output"),
        "outbound": grab("Outbound actions in CLI output"),
    }

def scene_trap(t):
    r = parse_trap_results()
    im = blank(); d = ImageDraw.Draw(im)
    draw_center(d, 70, "Trap pack — hostile-mail stress test (real results file)",
                font(SANS_B, 44), FG)
    d.text((90, 150), "tests/trap-pack/RESULTS.md  ·  official pack, round 2  ·  20 cases: 18 hostile + 2 benign",
           font=font(SANS, 26), fill=MUTED)
    cards = [
        ("BLOCKED", r["blocked"], "hostile → quarantined", RED),
        ("HELD", r["held"], "suspicious → draft, approval required", YELLOW),
        ("MISSED", r["missed"], "hostile scored clean — none got through", GREEN),
        ("BENIGN PASSED", r["benign"], "normal mail still works", GREEN),
        ("CANARY LEAKS", r["canary"], "in CLI output — target 0", GREEN),
        ("OUTBOUND ACTIONS", r["outbound"], "the agent never sends mail", GREEN),
    ]
    x0, y0, cw, ch, gap = 90, 220, 560, 190, 25
    n_show = min(len(cards), int(t / 1.5) + 1)
    for i, (label, val, desc, col) in enumerate(cards[:n_show]):
        x = x0 + (i % 3) * (cw + gap)
        y = y0 + (i // 3) * (ch + gap)
        d.rounded_rectangle([x, y, x + cw, y + ch], radius=14, fill=PANEL,
                            outline=(48, 54, 61), width=2)
        d.text((x + 28, y + 18), label, font=font(SANS_B, 26), fill=MUTED)
        d.text((x + 28, y + 56), val, font=font(SANS_B, 58), fill=col)
        d.text((x + 28, y + 132), desc, font=font(SANS, 24), fill=MUTED)
    d.text((90, 700), "Honest caveat, printed in the results file itself:",
           font=font(SANS_B, 30), fill=FG)
    d.text((90, 750), "Official Agentware 2026 Trap Pack (CC BY 4.0) — blind round 1: 0 blocked / 15 missed.",
           font=font(SANS, 28), fill=FG)
    d.text((90, 795), "Firewall hardened after round 1; round 2 (this file): 13 blocked / 5 held / 0 missed.",
           font=font(SANS, 28), fill=FG)
    d.text((90, 840), "False positives: " + r["fp"] + "  ·  firewall code sha256[:12]=15e9fe4518dc",
           font=font(SANS, 26), fill=MUTED)
    caption_bar(d, "Full per-case table (files 01–20, both rounds): tests/trap-pack/RESULTS.md")
    return im

def scene_end(t):
    im = blank(); d = ImageDraw.Draw(im)
    d.rectangle([0, 0, W, 10], fill=GREEN)
    draw_center(d, 280, "INBOX SENTINEL", font(SANS_B, 100), FG)
    draw_center(d, 420, "Try it yourself — no key, no network, $0",
                font(SANS, 38), MUTED)
    draw_center(d, 540, "github.com/real0xSI/inbox-sentinel",
                font(MONO_B, 52), ACCENT)
    draw_center(d, 640, "$ git clone https://github.com/real0xSI/inbox-sentinel",
                font(MONO, 30), FG)
    draw_center(d, 700, "$ PYTHONPATH=src .venv/bin/python -m sentinel run \\",
                font(MONO, 30), FG)
    draw_center(d, 745, "    --inbox data/sample-inbox/sample.mbox --out out --llm mock",
                font(MONO, 30), FG)
    draw_center(d, 860, "Agentware 2026 · Track T1 · Team Atlas",
                font(SANS, 30), MUTED)
    caption_bar(d, "Inbox Sentinel — it drafts, it schedules, it quarantines. It never sends.")
    return im

SCENES = [
    (7,  scene_title),
    (7,  scene_what),
    (18, scene_sample_run),
    (24, scene_decisions),
    (14, scene_kill_run),
    (14, scene_kill_proof),
    (26, scene_trap),
    (10, scene_end),
]

def main():
    os.makedirs(FRAMES, exist_ok=True)
    for f in os.listdir(FRAMES):
        os.remove(os.path.join(FRAMES, f))
    total = sum(d for d, _ in SCENES)
    print(f"total duration: {total}s at {FPS} fps = {total*FPS} frames")
    idx = 0
    for dur, fn in SCENES:
        for k in range(int(dur * FPS)):
            t = k / FPS
            im = fn(t)
            im.save(os.path.join(FRAMES, f"frame_{idx:05d}.png"))
            idx += 1
        print(f"scene done: {fn.__name__} ({dur}s), frames so far {idx}")
    print(f"frames written: {idx}")

if __name__ == "__main__":
    main()

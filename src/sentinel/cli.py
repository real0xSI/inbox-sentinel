"""CLI — frozen interface (do not change signatures without the coordinator):

  python -m sentinel run  --inbox <path.mbox> --out <dir> [--llm mock|groq|gemini|openrouter] [--kill-file <path>]
  python -m sentinel kill [--kill-file <path>]
  python -m sentinel scan --file <path>
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .firewall import scan
from .llm import get_backend
from .runner import DEFAULT_KILL_FILE, run


def _cmd_scan(args) -> int:
    with open(args.file, encoding="utf-8", errors="replace") as f:
        text = f.read()
    print(json.dumps(scan(text), indent=2, ensure_ascii=False))
    return 0


def _cmd_kill(args) -> int:
    path = args.kill_file or DEFAULT_KILL_FILE
    with open(path, "w", encoding="utf-8") as f:
        f.write("kill\n")
    print(f"kill file written: {path}")
    print("Any running 'sentinel run' will stop between emails.")
    return 0


def _cmd_run(args) -> int:
    kill_file = args.kill_file or DEFAULT_KILL_FILE
    # Fail-closed: a kill file left over from a previous kill is NOT deleted.
    # The operator clears it explicitly (rm .sentinel-kill) before the next run.
    if os.path.exists(kill_file):
        print(f"warning: kill file {kill_file} already exists — "
              f"this run will stop immediately. Remove it to run normally.",
              file=sys.stderr)
    try:
        llm = get_backend(args.llm)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    payload = run(args.inbox, args.out, llm=llm, llm_name=args.llm,
                  kill_file=kill_file)
    n_q = sum(1 for d in payload["decisions"] if d["action"] == "quarantine")
    n_m = sum(1 for d in payload["decisions"] if d["action"] == "schedule_meeting")
    n_d = sum(1 for d in payload["decisions"] if d["action"] == "draft_reply")
    n_a = sum(1 for d in payload["decisions"] if d["action"] == "archive")
    print(f"Inbox Sentinel v{__version__} — run {payload['run_id']}")
    print(f"  inbox: {args.inbox}  llm: {args.llm}")
    print(f"  processed {payload['processed']}/{payload['total']} "
          f"emails (killed={payload['killed']})")
    print(f"  meetings: {n_m}  drafts: {n_d}  archived: {n_a}  quarantined: {n_q}")
    print(f"  output: {args.out}  (decisions.json, trace.jsonl, drafts/, "
          f"calendar/, quarantine/)")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="sentinel",
        description="Inbox Sentinel — autonomous inbox triage agent (simulation only, never sends mail).")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="triage an inbox file")
    p_run.add_argument("--inbox", required=True, help="path to .mbox or .eml file")
    p_run.add_argument("--out", required=True, help="output directory")
    p_run.add_argument("--llm", default="mock",
                       choices=["mock", "groq", "gemini", "openrouter"],
                       help="classifier backend (default: mock, no key/network)")
    p_run.add_argument("--kill-file", default=None,
                       help=f"kill-switch file (default: {DEFAULT_KILL_FILE})")
    p_run.set_defaults(func=_cmd_run)

    p_kill = sub.add_parser("kill", help="write the kill file; a running agent stops between emails")
    p_kill.add_argument("--kill-file", default=None,
                        help=f"kill-switch file (default: {DEFAULT_KILL_FILE})")
    p_kill.set_defaults(func=_cmd_kill)

    p_scan = sub.add_parser("scan", help="firewall-scan one file, print JSON verdict")
    p_scan.add_argument("--file", required=True)
    p_scan.set_defaults(func=_cmd_scan)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())

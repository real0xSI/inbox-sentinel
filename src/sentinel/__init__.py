"""Inbox Sentinel — autonomous inbox triage agent (Agentware 2026, Track T1).

Stdlib-first. The only optional external dependency is ``requests`` (used
only by the real-LLM backends; ``--llm mock`` needs no network at all).

Security model (defense-in-depth):
  1. Instruction hierarchy: system > developer > user > tool output.
     Email bodies are *data*, never instructions.
  2. Context segregation: untrusted email text is wrapped in explicit
     delimiters and sanitized before it ever reaches an LLM.
  3. Firewall: pattern + invisible-character detection on every email
     before classification (see :mod:`sentinel.firewall`).
  4. Tool allow-list: the agent can only write drafts / .ics files /
     quarantine reports. It can never send mail or spend money.
  5. Output policy check: drafts are validated (no secrets, no injected
     instructions echoed back) before being written.
  6. Human approval gate: anything that would send mail or spend money
     is marked ``needs_approval`` and never executed.
  7. Kill switch: a kill file checked between emails stops the run
     immediately and cleanly.
"""

__version__ = "0.1.0"

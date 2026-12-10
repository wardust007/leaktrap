"""Append-only JSON Lines audit log of every intercepted install."""

import json
import os
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from .config import home

# Environment variables that reveal which AI agent ran the command.
AGENT_HINTS = [
    ("CLAUDECODE", "Claude Code"),
    ("CLAUDE_CODE_ENTRYPOINT", "Claude Code"),
    ("CURSOR_TRACE_ID", "Cursor"),
    ("CURSOR_AGENT", "Cursor"),
    ("CODEX_SANDBOX", "Codex"),
    ("GEMINI_CLI", "Gemini CLI"),
    ("AIDER_MODEL", "Aider"),
    ("CLINE_ACTIVE", "Cline"),
    ("WINDSURF_SESSION", "Windsurf"),
    ("GITHUB_ACTIONS", "GitHub Actions"),
]


def log_path() -> Path:
    return Path(os.environ.get("PKGCATCHER_LOG") or home() / "log.jsonl")


def detect_agent(default="terminal") -> str:
    for var, name in AGENT_HINTS:
        if os.environ.get(var):
            return name
    return os.environ.get("PKGCATCHER_AGENT", default)


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def record(verdicts, command: str, decision: str, via: str, agent: str | None = None, path: Path | None = None):
    path = path or log_path()
    agent = agent or detect_agent()
    now = _now()
    rows = [{"type": "install", "time": now, "command": command, "decision": decision,
             "via": via, "agent": agent, "cwd": os.getcwd(), "packages": len(verdicts)}]
    for v in verdicts:
        info = asdict(v.info) if v.info else None
        rows.append({"type": "package", "time": now, "ecosystem": v.ecosystem, "name": v.name,
                     "decision": v.decision, "via": via, "agent": agent, "command": command,
                     "reasons": [asdict(r) for r in v.reasons], "info": info})
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fh:
            for row in rows:
                fh.write(json.dumps(row) + "\n")
    except OSError:
        pass  # never break an install because the log is not writable


def read(path: Path | None = None) -> list:
    path = path or log_path()
    if not path.is_file():
        return []
    events = []
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            try:
                events.append(json.loads(line))
            except ValueError:
                continue
    return events

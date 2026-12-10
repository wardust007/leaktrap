"""Intercept an install, inspect each package, then block it or hand it to the real tool."""

import json
import os
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import audit, config
from .checks import ALLOW, BLOCK, WARN, assess, normalize
from .parse import requests_for, requests_in_shell
from .registry import Registry
from .ui import Paint, eco_label, verdict_panel

EXIT_BLOCKED = 2


def inspect(requests, cfg, registry=None) -> list:
    """Look up every requested package in parallel and return verdicts in order."""
    registry = registry or Registry(cfg)
    if not requests:
        return []

    def one(req):
        listed = cfg["deny"].get(req.ecosystem, []) + cfg["allow"].get(req.ecosystem, [])
        if normalize(req.ecosystem, req.name) in {normalize(req.ecosystem, n) for n in listed}:
            return assess(req.ecosystem, req.name, None, cfg)  # no lookup needed
        return assess(req.ecosystem, req.name, registry.lookup(req.ecosystem, req.name), cfg)

    with ThreadPoolExecutor(max_workers=min(8, len(requests))) as pool:
        return list(pool.map(one, requests))


def overall(verdicts) -> str:
    decisions = {v.decision for v in verdicts}
    return BLOCK if BLOCK in decisions else WARN if WARN in decisions else ALLOW


def _ask(prompt: str) -> bool:
    try:
        with open("CON" if os.name == "nt" else "/dev/tty", "r+") as tty:
            tty.write(prompt)
            tty.flush()
            return tty.readline().strip().lower() in ("y", "yes")
    except OSError:
        return False


def resolve_warnings(final: str, cfg: dict, interactive: bool) -> str:
    """Apply the on_warning policy. Returns the decision to enforce."""
    if final != WARN:
        return final
    policy = cfg["on_warning"]
    if policy == "block":
        return BLOCK
    if policy == "ask" and interactive:
        return WARN if _ask("  Install anyway? [y/N] ") else BLOCK
    return WARN


def check_command(requests, command: str, via: str, cfg=None, registry=None, interactive=False, stream=None):
    """Inspect, print the panel, log it. Returns (decision, verdicts)."""
    cfg = cfg or config.load()
    stream = stream or sys.stderr
    verdicts = inspect(requests, cfg, registry)
    if not verdicts:
        return ALLOW, verdicts
    final = overall(verdicts)
    print(verdict_panel(verdicts, command, final, Paint(stream)), file=stream, flush=True)
    enforced = resolve_warnings(final, cfg, interactive)
    if enforced == BLOCK and final != BLOCK:
        print(Paint(stream).decision(BLOCK, " ✖ Blocked by your on_warning setting."), file=stream)
    audit.record(verdicts, command, enforced, via)
    return enforced, verdicts


# ------------------------------------------------------------------ shims
def shim_dir() -> Path:
    return config.home() / "bin"


def find_real(tool: str) -> str | None:
    """Find the real executable on PATH, skipping our own shims."""
    mine = os.path.normcase(str(shim_dir().resolve()))
    parts = [p for p in os.environ.get("PATH", "").split(os.pathsep)
             if p and os.path.normcase(str(Path(p).resolve())) != mine]
    return shutil.which(tool, path=os.pathsep.join(parts))


def run_shim(tool: str, args: list) -> int:
    """Entry point for the pip/npm/... shims: check, then run the real tool."""
    real = find_real(tool)
    if real is None:
        print(f"pkgcatcher: could not find the real '{tool}' on PATH", file=sys.stderr)
        return 127
    if not os.environ.get("PKGCATCHER_ACTIVE"):  # skip nested calls from the real tool
        requests = requests_for([tool] + args)
        if requests:
            command = " ".join([tool] + args)
            interactive = sys.stdin.isatty() and sys.stderr.isatty()
            decision, _ = check_command(requests, command, via="shim", interactive=interactive)
            if decision == BLOCK:
                return EXIT_BLOCKED
    env = dict(os.environ, PKGCATCHER_ACTIVE="1")
    if os.name == "nt":
        return subprocess.call([real] + args, env=env)
    os.execve(real, [real] + args, env)
    return 0  # not reached


# ------------------------------------------------------- Claude Code hook
def run_hook(stdin=None, stdout=None, stderr=None, registry=None) -> int:
    """PreToolUse hook for Claude Code (and compatible agents).

    Reads the tool call as JSON on stdin. Exit code 2 blocks the call and the
    reason on stderr is shown to the agent, so it learns why and can pick a
    real package instead.
    """
    stdin, stdout, stderr = stdin or sys.stdin, stdout or sys.stdout, stderr or sys.stderr
    try:
        event = json.load(stdin)
    except ValueError:
        return 0
    command = (event.get("tool_input") or {}).get("command")
    if not isinstance(command, str) or not command.strip():
        return 0
    cwd = Path(event.get("cwd") or os.getcwd())
    requests = requests_in_shell(command, cwd)
    if not requests:
        return 0
    cfg = config.load()
    verdicts = inspect(requests, cfg, registry)
    final = overall(verdicts)
    enforced = final
    if final == WARN and cfg["on_warning"] == "block":
        enforced = BLOCK
    audit.record(verdicts, command, enforced, via="agent-hook", agent=audit.detect_agent("Claude Code"))
    caught = [v for v in verdicts if v.decision == BLOCK or (enforced == BLOCK and v.decision == WARN)]
    if enforced == BLOCK:
        lines = ["Package Catcher blocked this install. Nothing was downloaded."]
        lines += [f"- {v.name} ({eco_label(v.ecosystem)}): {v.summary}" for v in caught]
        lines.append("Check the package name. If it was a guess, find the real package; do not "
                     "retry the same name. A human can allow it with: pkgcatcher allow <name>")
        print("\n".join(lines), file=stderr)
        return EXIT_BLOCKED
    if final == WARN and cfg["on_warning"] == "ask":
        reason = "; ".join(f"{v.name}: {v.summary}" for v in verdicts if v.decision == WARN)
        json.dump({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask",
                                          "permissionDecisionReason": f"Package Catcher warning: {reason}"}}, stdout)
    return 0

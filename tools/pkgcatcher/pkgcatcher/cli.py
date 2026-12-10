"""Command line: pkgcatcher <command>."""

import argparse
import json
import os
import sys
import time

from . import __version__, audit, config
from .checks import BLOCK
from .parse import Request, requests_for, tool_name
from .ui import ICONS, Paint, dashboard, eco_label

KNOWN_TOOLS = {"pip", "python", "uv", "uvx", "pipx", "poetry", "npm", "npx", "pnpm", "pnpx", "yarn", "bun", "bunx"}


def cmd_check(a) -> int:
    from .guard import check_command

    words = a.packages
    if words and tool_name(words[0]) in KNOWN_TOOLS:
        reqs = requests_for(words)
        command = " ".join(words)
    else:
        eco = "npm" if a.npm else "pypi"
        reqs = [Request(eco, n, "check") for n in words]
        command = f"check {' '.join(words)}"
    if not reqs:
        print("pkgcatcher: no packages to check in that command", file=sys.stderr)
        return 0
    decision, _ = check_command(reqs, command, via="check")
    return 2 if decision == BLOCK else 0


def cmd_install(a) -> int:
    from . import install

    p = Paint(sys.stdout)
    shims = install.install_shims()
    print(p("✔", "green"), f"Shims for {', '.join(s.stem for s in shims) or 'nothing (no package tools found)'} in {install.shim_dir()}")
    if os.name == "nt":
        print(p("→", "yellow"), "Put the shims first on PATH (PowerShell, then open a new terminal):")
        print(f'   [Environment]::SetEnvironmentVariable("Path", "{install.shim_dir()};" + '
              f'[Environment]::GetEnvironmentVariable("Path", "User"), "User")')
    elif a.no_profile:
        print(p("→", "yellow"), f"Add this to your shell profile:  {install.path_line()}")
    else:
        changed = install.add_to_profiles()
        where = ", ".join(str(c) for c in changed) or "already present"
        print(p("✔", "green"), f"PATH line added to {where}. Open a new terminal to activate it.")
    if not a.no_claude:
        path = install.add_claude_hook(project=a.project)
        print(p("✔", "green"), f"Claude Code PreToolUse hook added to {path}")
    print(p("\nPackage Catcher is on. Every pip/npm/npx/uv/yarn/pnpm install is now checked first.", "bold"))
    print("Watch it live with:  pkgcatcher watch")
    return 0


def cmd_uninstall(a) -> int:
    from . import install

    removed = install.uninstall_shims()
    profiles = install.remove_from_profiles()
    hooks = [install.remove_claude_hook(project=False), install.remove_claude_hook(project=True)]
    print(f"Removed {len(removed)} shims, PATH lines from {len(profiles)} profile(s), "
          f"hooks from {sum(1 for h in hooks if h)} settings file(s). Your audit log is kept.")
    return 0


def cmd_status(a) -> int:
    from . import install

    print(json.dumps(install.status(), indent=2))
    return 0


def _filter(events, a):
    if getattr(a, "since", None):
        events = [e for e in events if e.get("time", "") >= a.since]
    return events


def cmd_stats(a) -> int:
    events = _filter(audit.read(), a)
    if a.json:
        pkgs = [e for e in events if e.get("type") == "package"]
        out = {d: sum(1 for e in pkgs if e["decision"] == d) for d in ("allow", "warn", "block")}
        out["installs"] = sum(1 for e in events if e.get("type") == "install")
        print(json.dumps(out))
        return 0
    print(dashboard(events, Paint(sys.stdout)))
    return 0


def cmd_watch(a) -> int:
    paint = Paint(sys.stdout)
    path = audit.log_path()
    last = None
    try:
        while True:
            stamp = path.stat().st_mtime if path.exists() else 0
            if stamp != last:
                last = stamp
                screen = dashboard(_filter(audit.read(), a), paint, recent=a.recent)
                sys.stdout.write("\033[2J\033[H" if paint.on else "\n")
                sys.stdout.write(screen + "\n" + paint(f" watching {path}  ·  Ctrl+C to stop", "grey") + "\n")
                sys.stdout.flush()
            time.sleep(a.interval)
    except KeyboardInterrupt:
        return 0


def cmd_log(a) -> int:
    events = [e for e in audit.read() if e.get("type") == "package"]
    if a.blocked:
        events = [e for e in events if e["decision"] != "allow"]
    events = events[-a.n:]
    if a.json:
        for e in events:
            print(json.dumps(e))
        return 0
    p = Paint(sys.stdout)
    for e in events:
        msg = "; ".join(r["message"] for r in e.get("reasons", []) if r["severity"] == e["decision"]) or "looks fine"
        print(f"{p(e['time'][:19].replace('T', ' '), 'grey')} {p.decision(e['decision'], ICONS[e['decision']])} "
              f"{e['name']:<28} {eco_label(e['ecosystem']):<4} {p(e.get('agent', ''), 'cyan')}  {msg}")
    if not events:
        print("No entries yet.")
    return 0


def _list_edit(a, key) -> int:
    eco = "npm" if a.npm else "pypi"
    path = config.home() / "config.json"
    user = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    current = list((user.get(key) or {}).get(eco, []))
    other = "deny" if key == "allow" else "allow"
    other_list = [n for n in (user.get(other) or {}).get(eco, []) if n not in a.names]
    for n in a.names:
        if n not in current:
            current.append(n)
    config.save_user({key: {eco: current}, other: {eco: other_list}})
    print(f"{'Allowed' if key == 'allow' else 'Denied'} on {eco_label(eco)}: {', '.join(a.names)}  ({path})")
    return 0


def cmd_config(a) -> int:
    print(json.dumps(config.load(), indent=2))
    print(f"# files read: {[str(p) for p in config.config_files() if p.is_file()] or 'none (defaults)'}", file=sys.stderr)
    return 0


def cmd_demo(a) -> int:
    from . import demo

    return demo.run(fast=a.fast, stream=sys.stdout)


def build_parser():
    p = argparse.ArgumentParser(
        prog="pkgcatcher",
        description="Catch hallucinated, look-alike and risky packages before an AI agent installs them.")
    p.add_argument("--version", action="version", version=f"pkgcatcher {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("check", help="check packages or a whole install command, without installing")
    s.add_argument("--npm", action="store_true", help="names are npm packages (default: PyPI)")
    s.add_argument("packages", nargs=argparse.REMAINDER, help="names, or a command like: pip install x")
    s.set_defaults(fn=cmd_check)

    s = sub.add_parser("install", help="switch it on: PATH shims + Claude Code hook")
    s.add_argument("--no-profile", action="store_true", help="don't edit ~/.bashrc / ~/.zshrc")
    s.add_argument("--no-claude", action="store_true", help="don't add the Claude Code hook")
    s.add_argument("--project", action="store_true", help="put the hook in ./.claude/settings.json")
    s.set_defaults(fn=cmd_install)

    s = sub.add_parser("uninstall", help="switch it off (keeps the audit log)")
    s.set_defaults(fn=cmd_uninstall)

    s = sub.add_parser("status", help="show what is switched on")
    s.set_defaults(fn=cmd_status)

    s = sub.add_parser("stats", help="summary: how many caught, blocked and why")
    s.add_argument("--json", action="store_true")
    s.add_argument("--since", help="only events since this ISO date, e.g. 2026-12-01")
    s.set_defaults(fn=cmd_stats)

    s = sub.add_parser("watch", help="live dashboard that updates as agents install")
    s.add_argument("--interval", type=float, default=1.0)
    s.add_argument("--recent", type=int, default=12)
    s.add_argument("--since")
    s.set_defaults(fn=cmd_watch)

    s = sub.add_parser("log", help="the audit trail, one line per package")
    s.add_argument("-n", type=int, default=30)
    s.add_argument("--blocked", action="store_true", help="only warned/blocked")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_log)

    for name, key in (("allow", "allow"), ("deny", "deny")):
        s = sub.add_parser(name, help=f"always {name} these package names")
        s.add_argument("--npm", action="store_true")
        s.add_argument("names", nargs="+")
        s.set_defaults(fn=lambda a, key=key: _list_edit(a, key))

    s = sub.add_parser("config", help="print the settings in effect")
    s.set_defaults(fn=cmd_config)

    s = sub.add_parser("demo", help="watch it catch a simulated agent (offline, safe)")
    s.add_argument("--fast", action="store_true")
    s.set_defaults(fn=cmd_demo)
    return p


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else list(argv)
    # Internal entry points used by the shims and the agent hook.
    if argv[:1] == ["shim"] and len(argv) >= 2:
        from .guard import run_shim

        return run_shim(argv[1], argv[2:])
    if argv[:1] == ["hook"]:
        from .guard import run_hook

        return run_hook()
    args = build_parser().parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())

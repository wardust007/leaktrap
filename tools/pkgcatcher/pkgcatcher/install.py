"""Switch the catcher on: PATH shims for each package tool, plus an agent hook."""

import json
import os
import shlex
import sys
from pathlib import Path

from . import config
from .guard import find_real, shim_dir

TOOLS = ["pip", "pip3", "uv", "uvx", "pipx", "poetry", "npm", "npx", "pnpm", "pnpx", "yarn", "bun", "bunx"]
MARK = "# added by pkgcatcher"
PKG_ROOT = str(Path(__file__).resolve().parent.parent)


def _launcher(args_expr: str) -> str:
    """Python one-liner that runs pkgcatcher from this install, wherever it lives."""
    root = PKG_ROOT.replace("\\", "\\\\")
    return (f"import sys;sys.path.insert(0,r'{root}');from pkgcatcher.cli import main;"
            f"sys.exit(main({args_expr}))")


def _write_launcher(path: Path, args_expr: str):
    py = sys.executable
    code = _launcher(args_expr)
    if os.name == "nt":
        path = path.with_suffix(".cmd")
        path.write_text(f'@echo off\r\n"{py}" -c "{code}" %*\r\n', encoding="utf-8")
    else:
        path.write_text(f"#!/bin/sh\n{MARK}\nexec '{py}' -c \"{code}\" \"$@\"\n", encoding="utf-8")
        path.chmod(0o755)
    return path


def install_shims(tools=None) -> list:
    folder = shim_dir()
    folder.mkdir(parents=True, exist_ok=True)
    made = []
    for tool in tools or TOOLS:
        if find_real(tool):  # only wrap tools that are installed
            made.append(_write_launcher(folder / tool, f"['shim','{tool}']+sys.argv[1:]"))
    return made


def hook_command() -> str:
    folder = shim_dir()
    folder.mkdir(parents=True, exist_ok=True)
    path = _write_launcher(folder / "pkgcatcher-hook", "['hook']")
    return f'"{path}"' if os.name == "nt" else shlex.quote(str(path))


def profile_files() -> list:
    home = Path.home()
    return [p for p in (home / ".bashrc", home / ".zshrc", home / ".profile") if p.exists()] or [home / ".profile"]


def path_line() -> str:
    return f'export PATH="{shim_dir()}:$PATH"  {MARK}'


def add_to_profiles() -> list:
    changed = []
    for p in profile_files():
        text = p.read_text(encoding="utf-8") if p.exists() else ""
        if MARK in text:
            continue
        with p.open("a", encoding="utf-8") as fh:
            fh.write(("\n" if text and not text.endswith("\n") else "") + path_line() + "\n")
        changed.append(p)
    return changed


def remove_from_profiles() -> list:
    changed = []
    for p in profile_files():
        if p.exists():
            lines = p.read_text(encoding="utf-8").splitlines(keepends=True)
            kept = [ln for ln in lines if MARK not in ln]
            if kept != lines:
                p.write_text("".join(kept), encoding="utf-8")
                changed.append(p)
    return changed


def claude_settings_path(project: bool) -> Path:
    return (Path.cwd() if project else Path.home()) / ".claude" / "settings.json"


def _is_ours(hook: dict) -> bool:
    return "pkgcatcher" in str(hook.get("command", ""))


def add_claude_hook(project=False) -> Path:
    path = claude_settings_path(project)
    data = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    groups = data.setdefault("hooks", {}).setdefault("PreToolUse", [])
    for g in groups:
        g["hooks"] = [h for h in g.get("hooks", []) if not _is_ours(h)]
    groups[:] = [g for g in groups if g.get("hooks")]
    groups.append({"matcher": "Bash", "hooks": [{"type": "command", "command": hook_command(), "timeout": 60}]})
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return path


def remove_claude_hook(project=False) -> Path | None:
    path = claude_settings_path(project)
    if not path.is_file():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    groups = (data.get("hooks") or {}).get("PreToolUse") or []
    for g in groups:
        g["hooks"] = [h for h in g.get("hooks", []) if not _is_ours(h)]
    if "hooks" in data and "PreToolUse" in data["hooks"]:
        data["hooks"]["PreToolUse"] = [g for g in groups if g.get("hooks")]
        if not data["hooks"]["PreToolUse"]:
            del data["hooks"]["PreToolUse"]
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return path


def uninstall_shims() -> list:
    folder = shim_dir()
    removed = []
    if folder.is_dir():
        for f in folder.iterdir():
            if f.stem in TOOLS or f.stem == "pkgcatcher-hook":
                f.unlink()
                removed.append(f)
    return removed


def status() -> dict:
    folder = shim_dir()
    on_path = any(Path(p).resolve() == folder.resolve() for p in os.environ.get("PATH", "").split(os.pathsep) if p)
    shims = sorted(f.stem for f in folder.iterdir() if f.stem in TOOLS) if folder.is_dir() else []
    hooks = {}
    for project in (False, True):
        p = claude_settings_path(project)
        if p.is_file():
            try:
                groups = (json.loads(p.read_text(encoding="utf-8")).get("hooks") or {}).get("PreToolUse") or []
                hooks[str(p)] = any(_is_ours(h) for g in groups for h in g.get("hooks", []))
            except ValueError:
                hooks[str(p)] = False
    return {"shim_dir": str(folder), "shims": shims, "shims_on_path": on_path,
            "claude_hooks": hooks, "config_files": [str(p) for p in config.config_files() if p.is_file()]}

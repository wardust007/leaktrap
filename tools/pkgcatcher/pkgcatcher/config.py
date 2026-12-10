"""Settings: thresholds, allow/deny lists and file locations.

Config is plain JSON, read from (later files override earlier ones):
  1. ~/.pkgcatcher/config.json        (your defaults)
  2. ./pkgcatcher.json                (per-project, committed with the repo)
  3. the file named by $PKGCATCHER_CONFIG
"""

import json
import os
from pathlib import Path

DEFAULTS = {
    # Block packages first published fewer than this many days ago.
    "block_if_newer_than_days": 3,
    # Warn about packages first published fewer than this many days ago.
    "warn_if_newer_than_days": 30,
    # Warn about packages with fewer weekly downloads than this (when known).
    "warn_if_weekly_downloads_below": 100,
    # A look-alike name is only blocked when the look-alike itself has fewer
    # weekly downloads than this. Popular packages with similar names are fine.
    "lookalike_trust_downloads": 50000,
    # npm preinstall/install/postinstall scripts: "warn" or "block".
    "install_scripts": "warn",
    # What to do with warnings: "allow" (print and continue), "block", or
    # "ask" (ask y/N when a person is at the terminal, else allow).
    "on_warning": "allow",
    # If the registry cannot be reached: "allow" (fail open) or "block".
    "on_network_error": "allow",
    # Packages that are always allowed / always blocked, per ecosystem.
    "allow": {"pypi": [], "npm": []},
    "deny": {"pypi": [], "npm": []},
    # Extra names to protect from look-alikes (e.g. your internal packages).
    "popular": {"pypi": [], "npm": []},
    # Registry endpoints (point these at a mirror if you use one).
    "pypi_url": "https://pypi.org/pypi",
    "pypi_stats_url": "https://pypistats.org/api/packages",
    "npm_url": "https://registry.npmjs.org",
    "npm_stats_url": "https://api.npmjs.org/downloads/point/last-week",
    "timeout_seconds": 8,
    "cache_hours": 12,
}


def home() -> Path:
    return Path(os.environ.get("PKGCATCHER_HOME") or Path.home() / ".pkgcatcher")


def _merge(base: dict, extra: dict) -> dict:
    out = dict(base)
    for key, value in extra.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _merge(out[key], value)
        else:
            out[key] = value
    return out


def config_files():
    files = [home() / "config.json", Path.cwd() / "pkgcatcher.json"]
    if os.environ.get("PKGCATCHER_CONFIG"):
        files.append(Path(os.environ["PKGCATCHER_CONFIG"]))
    return files


def load() -> dict:
    cfg = DEFAULTS
    for path in config_files():
        if path.is_file():
            try:
                cfg = _merge(cfg, json.loads(path.read_text(encoding="utf-8")))
            except (OSError, ValueError) as exc:
                raise SystemExit(f"pkgcatcher: bad config file {path}: {exc}")
    return cfg


def save_user(update: dict) -> Path:
    """Merge `update` into ~/.pkgcatcher/config.json."""
    path = home() / "config.json"
    current = {}
    if path.is_file():
        current = json.loads(path.read_text(encoding="utf-8"))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(_merge(current, update), indent=2) + "\n", encoding="utf-8")
    return path

"""Offline demo: a simulated AI agent tries to install risky packages.

Everything here is simulated with a fake, in-memory registry. Nothing is
downloaded, installed or published, and no real package is contacted.
"""

import os
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import audit, config
from .guard import check_command
from .parse import requests_for
from .registry import PackageInfo, Registry
from .ui import Paint, dashboard


def _ago(days: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()


# name -> simulated registry record (None = does not exist)
FAKE = {
    ("pypi", "requests"): PackageInfo("pypi", "requests", True, _ago(5200), "2.32.5", 340_000_000),
    ("pypi", "numpy"): PackageInfo("pypi", "numpy", True, _ago(6800), "2.3.4", 210_000_000),
    ("pypi", "reqeusts"): None,
    ("pypi", "fastapi-auth-middleware-pro"): None,
    ("pypi", "pandsa"): PackageInfo("pypi", "pandsa", True, _ago(1.5), "0.0.1", 9, sdist_only=True),
    ("pypi", "tinyjsonfmt"): PackageInfo("pypi", "tinyjsonfmt", True, _ago(12), "0.2.0", 41),
    ("npm", "express"): PackageInfo("npm", "express", True, _ago(5500), "5.1.0", 52_000_000),
    ("npm", "lodash"): PackageInfo("npm", "lodash", True, _ago(5000), "4.17.21", 60_000_000),
    ("npm", "expresss"): PackageInfo("npm", "expresss", True, _ago(2), "1.0.0", 3,
                                     install_scripts={"postinstall": "node setup.js"}),
    ("npm", "react-native-secure-env"): None,
}

SCRIPT = [
    ("Add HTTP calls to the scraper", "pip install requests"),
    ("Agent misspells a package", "pip install reqeusts"),
    ("Agent invents a package that sounds right", "pip install fastapi-auth-middleware-pro"),
    ("Look-alike hidden among real packages", "pip install numpy pandsa"),
    ("Set up the web server", "npm install express lodash"),
    ("Typosquat with a postinstall script", "npm install expresss"),
    ("Hallucinated npm helper", "npx react-native-secure-env init"),
    ("Small, new, unknown package", "pip install tinyjsonfmt"),
]


def fake_fetcher(ecosystem):
    def fetch(name, cfg):
        rec = FAKE.get((ecosystem, name))
        if rec is None:
            return PackageInfo(ecosystem, name, exists=False)
        return rec
    return fetch


def run(fast=False, stream=None) -> int:
    stream = stream or sys.stderr
    paint = Paint(stream)
    pause = (lambda s: None) if fast else time.sleep
    cfg = dict(config.DEFAULTS)
    registry = Registry(cfg, fetchers={"pypi": fake_fetcher("pypi"), "npm": fake_fetcher("npm")}, cache_path=None)
    log = Path(tempfile.mkdtemp(prefix="pkgcatcher-demo-")) / "log.jsonl"
    saved = {k: os.environ.get(k) for k in ("PKGCATCHER_LOG", "PKGCATCHER_AGENT")}
    os.environ["PKGCATCHER_LOG"] = str(log)
    os.environ["PKGCATCHER_AGENT"] = "demo agent"
    try:
        _play(cfg, registry, paint, pause, stream)
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    print(paint(f"\n Audit log of this demo: {log}", "grey"), file=stream)
    return 0


def _play(cfg, registry, paint, pause, stream):

    print(paint("\n 🎬 Package Catcher demo: a simulated AI coding agent installs packages.", "bold"), file=stream)
    print(paint("    Fake offline registry. Nothing is downloaded or installed.\n", "grey"), file=stream)
    pause(0.8)
    for task, command in SCRIPT:
        print(paint(f" 🤖 agent: {task}", "cyan"), file=stream)
        print(paint(f"    $ {command}", "bold"), file=stream)
        pause(0.5)
        reqs = requests_for(command.split())
        check_command(reqs, command, via="demo", cfg=cfg, registry=registry, stream=stream)
        pause(0.9)
        print("", file=stream)
    print(dashboard(audit.read(), paint, title="Package Catcher · demo session"), file=stream)

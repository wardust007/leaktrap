"""Build the LeakTrap desktop app for the computer this runs on.

    python -m pip install pyinstaller
    python packaging/build.py

Output in dist/: LeakTrap.exe (Windows), LeakTrap.app (Mac), LeakTrap (Linux).
The GitHub "desktop apps" workflow runs this on all three and attaches the results to each release.
"""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
args = [
    sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean",
    "--name", "LeakTrap",
    "--collect-data", "leaktrap",          # the built-in attack suites (leaktrap/suites/*.json)
    "--paths", str(ROOT),
    "--distpath", str(ROOT / "dist"), "--workpath", str(ROOT / "build"), "--specpath", str(ROOT / "build"),
]
if sys.platform == "darwin":
    # A normal Mac app: no Terminal window. The dashboard's QUIT button (or closing the tab) stops it.
    args += ["--windowed", "--osx-bundle-identifier", "net.blackprompt.leaktrap"]
else:
    # One file to download. Windows/Linux keep a small window that says where reports go; closing it stops LeakTrap.
    args += ["--onefile"]
args.append(str(ROOT / "packaging" / "leaktrap_app.py"))
sys.exit(subprocess.call(args, cwd=ROOT))

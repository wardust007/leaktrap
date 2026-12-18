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
ICON = ROOT / "packaging" / "icon"  # neon shield; drawn in icon.svg, exported to .ico/.icns/.png
if sys.platform == "darwin":
    # A normal Mac app: no Terminal window. The dashboard's QUIT button (or closing the tab) stops it.
    args += ["--windowed", "--osx-bundle-identifier", "net.blackprompt.leaktrap",
             "--icon", str(ICON / "LeakTrap.icns")]
elif sys.platform == "win32":
    # One file to download, with a small window that says where reports go; closing it stops LeakTrap.
    args += ["--onefile", "--icon", str(ICON / "LeakTrap.ico")]
else:
    # Linux: one file, same small window. Linux programs carry no icon; LeakTrap.png ships beside it.
    args += ["--onefile"]
args.append(str(ROOT / "packaging" / "leaktrap_app.py"))
sys.exit(subprocess.call(args, cwd=ROOT))

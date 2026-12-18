"""Entry point for the double-click desktop app (built with PyInstaller, see packaging/build.py).

Double-click: opens the dashboard. The app also runs itself with arguments
(for example `LeakTrap run ...`) to start each test, exactly like the `leaktrap` command.
"""
import multiprocessing
import sys

from leaktrap.cli import main

if __name__ == "__main__":
    multiprocessing.freeze_support()
    sys.exit(main())

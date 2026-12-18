"""Entry point for the double-click desktop app (built with PyInstaller, see packaging/build.py).

Double-click: opens the dashboard. The app also runs itself with arguments
(for example `LeakTrap run ...`) to start each test, exactly like the `leaktrap` command.
"""
import multiprocessing
import sys

from leaktrap.cli import main

if __name__ == "__main__":
    multiprocessing.freeze_support()
    # Windows: when the output goes to a file or pipe instead of a console window, the default
    # code page cannot print LeakTrap's emoji and the app would crash. Write UTF-8 instead.
    for stream in (sys.stdout, sys.stderr):
        if stream is not None and hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(main())

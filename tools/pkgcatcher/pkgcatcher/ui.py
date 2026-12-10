"""Terminal output: colours, the per-install verdict panel and the dashboard."""

import os
import sys
from collections import Counter

from .checks import ALLOW, BLOCK, WARN

ICONS = {ALLOW: "✔", WARN: "⚠", BLOCK: "✖"}
LABELS = {ALLOW: "ALLOWED", WARN: "WARNING", BLOCK: "BLOCKED"}


def _enable_windows_ansi():
    if os.name == "nt":
        try:
            import ctypes

            k = ctypes.windll.kernel32
            k.SetConsoleMode(k.GetStdHandle(-11), 7)
            k.SetConsoleMode(k.GetStdHandle(-12), 7)
        except Exception:
            pass


def use_color(stream) -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR") or os.environ.get("PKGCATCHER_COLOR"):
        return True
    return hasattr(stream, "isatty") and stream.isatty()


class Paint:
    CODES = {"red": "31", "green": "32", "yellow": "33", "blue": "34", "magenta": "35",
             "cyan": "36", "grey": "90", "bold": "1", "dim": "2"}

    def __init__(self, stream=None):
        stream = stream or sys.stderr
        self.on = use_color(stream)
        if self.on:
            _enable_windows_ansi()

    def __call__(self, text, *styles):
        if not self.on or not styles:
            return str(text)
        return "\033[" + ";".join(self.CODES[s] for s in styles) + "m" + str(text) + "\033[0m"

    def decision(self, decision, text=None):
        colour = {ALLOW: "green", WARN: "yellow", BLOCK: "red"}[decision]
        return self(text if text is not None else f"{ICONS[decision]} {LABELS[decision]}", colour, "bold")


def eco_label(ecosystem: str) -> str:
    return "PyPI" if ecosystem == "pypi" else "npm"


def verdict_panel(verdicts, command: str, final: str, paint: Paint) -> str:
    """The box printed every time an install is intercepted."""
    lines = []
    bar = paint("─" * 64, "magenta")
    lines.append(bar)
    lines.append(paint(" 🪤 Package Catcher", "magenta", "bold") + paint(f"  intercepted: {command[:70]}", "grey"))
    lines.append(bar)
    width = max([len(v.name) for v in verdicts] + [8])
    for v in verdicts:
        head = f" {paint.decision(v.decision, ICONS[v.decision])} {v.name.ljust(width)} {paint(eco_label(v.ecosystem).ljust(4), 'grey')}"
        notes = [r for r in v.reasons if r.severity != ALLOW or v.decision == ALLOW]
        if not notes:
            lines.append(f"{head}  {paint('looks fine', 'grey')}")
            continue
        first, *rest = notes
        lines.append(f"{head}  {_reason(first, paint)}")
        for r in rest:
            lines.append(" " * (width + 10) + _reason(r, paint))
    counts = Counter(v.decision for v in verdicts)
    tally = (f" checked {len(verdicts)} · "
             f"{paint(str(counts[ALLOW]) + ' allowed', 'green')} · "
             f"{paint(str(counts[WARN]) + ' warned', 'yellow')} · "
             f"{paint(str(counts[BLOCK]) + ' blocked', 'red')}")
    lines.append(bar)
    lines.append(tally)
    if final == BLOCK:
        lines.append(" " + paint.decision(BLOCK, "✖ INSTALL BLOCKED") +
                     paint("  nothing was downloaded. If you trust it: pkgcatcher allow <name>", "grey"))
    elif final == WARN:
        lines.append(" " + paint.decision(WARN, "⚠ INSTALL ALLOWED WITH WARNINGS"))
    else:
        lines.append(" " + paint.decision(ALLOW, "✔ INSTALL ALLOWED"))
    lines.append(bar)
    return "\n".join(lines)


def _reason(r, paint):
    colour = {ALLOW: "grey", WARN: "yellow", BLOCK: "red"}[r.severity]
    return paint(r.message, colour)


def _bar(n, total, width, colour, paint):
    filled = 0 if not total else max(1 if n else 0, round(width * n / total))
    return paint("█" * filled, colour) + paint("░" * (width - filled), "grey")


def dashboard(events: list, paint: Paint, recent: int = 12, title: str = "Package Catcher") -> str:
    """Summary of the audit log: tallies, top reasons and the latest catches."""
    pkgs = [e for e in events if e.get("type") == "package"]
    installs = [e for e in events if e.get("type") == "install"]
    counts = Counter(e["decision"] for e in pkgs)
    total = len(pkgs)
    out = []
    bar = paint("═" * 68, "magenta")
    out.append(bar)
    out.append(paint(f" 🪤 {title}", "magenta", "bold") + paint("  ·  live tally of every package an agent tried to install", "grey"))
    out.append(bar)
    blocked_installs = sum(1 for e in installs if e.get("decision") == BLOCK)
    out.append(f" Install commands intercepted: {paint(len(installs), 'bold')}"
               f"   stopped: {paint(blocked_installs, 'red', 'bold')}")
    out.append(f" Packages inspected:           {paint(total, 'bold')}")
    for d, colour in ((ALLOW, "green"), (WARN, "yellow"), (BLOCK, "red")):
        label = paint.decision(d, f"{ICONS[d]} {LABELS[d]}".ljust(10))
        out.append(f"   {label} {str(counts[d]).rjust(5)}  {_bar(counts[d], total, 30, colour, paint)}")
    reasons = Counter(r["code"] for e in pkgs if e["decision"] != ALLOW
                      for r in e.get("reasons", []) if r["severity"] != ALLOW)
    if reasons:
        out.append("")
        out.append(paint(" Why packages were caught", "bold"))
        for code, n in reasons.most_common(6):
            out.append(f"   {REASON_NAMES.get(code, code).ljust(34)} {str(n).rjust(4)}")
    caught = [e for e in pkgs if e["decision"] != ALLOW][-recent:]
    if caught:
        out.append("")
        out.append(paint(" Latest catches", "bold"))
        for e in reversed(caught):
            when = e.get("time", "")[5:16].replace("T", " ")
            msg = "; ".join(r["message"] for r in e.get("reasons", []) if r["severity"] != ALLOW)
            out.append(f"   {paint(when, 'grey')} {paint.decision(e['decision'], ICONS[e['decision']])} "
                       f"{e['name'][:28].ljust(28)} {paint(eco_label(e['ecosystem']).ljust(4), 'grey')} {msg[:60]}")
    elif not total:
        out.append("")
        out.append(paint(" Nothing intercepted yet. Try: pkgcatcher demo", "grey"))
    out.append(bar)
    return "\n".join(out)


REASON_NAMES = {
    "missing": "does not exist (hallucinated?)",
    "lookalike": "look-alike of a popular package",
    "new": "brand-new package",
    "unpopular": "almost no downloads",
    "scripts": "runs install scripts",
    "deprecated": "deprecated / yanked",
    "denylist": "on deny list",
    "unverified": "registry unreachable",
}

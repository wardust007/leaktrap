"""The risk checks. Each package gets a verdict: allow, warn or block, with reasons."""

import re
from dataclasses import dataclass, field

from . import popular
from .registry import PackageInfo

ALLOW, WARN, BLOCK = "allow", "warn", "block"
_RANK = {ALLOW: 0, WARN: 1, BLOCK: 2}

# Characters that look alike in a terminal or a chat transcript.
_HOMOGLYPHS = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("i", "l"), ("5", "s")]


@dataclass
class Reason:
    code: str
    severity: str  # allow (info), warn or block
    message: str


@dataclass
class Verdict:
    ecosystem: str
    name: str
    decision: str = ALLOW
    reasons: list = field(default_factory=list)
    info: PackageInfo | None = None

    def add(self, code, severity, message):
        self.reasons.append(Reason(code, severity, message))
        if _RANK[severity] > _RANK[self.decision]:
            self.decision = severity

    @property
    def summary(self) -> str:
        worst = [r for r in self.reasons if r.severity == self.decision] or self.reasons
        return "; ".join(r.message for r in worst) or "looks fine"


def normalize(ecosystem: str, name: str) -> str:
    if ecosystem == "pypi":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name.lower()


def skeleton(name: str) -> str:
    s = re.sub(r"[-_.]+", "", name.lower())
    for a, b in _HOMOGLYPHS:
        s = s.replace(a, b)
    return s


def edit_distance(a: str, b: str, limit: int = 3) -> int:
    """Damerau-Levenshtein (optimal string alignment) distance, capped at limit+1."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev2, prev = None, list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        if min(cur) > limit:
            return limit + 1
        prev2, prev = prev, cur
    return prev[-1]


def _max_edits(name: str) -> int:
    n = len(name)
    if n < 5:
        return 0  # too short: every short name is one edit from another
    return 1 if n < 9 else 2


def lookalike_of(ecosystem: str, name: str, extra_popular=()):
    """Return (popular_name, how) if `name` imitates a popular package, else None."""
    known = popular.names(ecosystem, extra_popular)
    norm_known = {normalize(ecosystem, p): p for p in known}
    norm = normalize(ecosystem, name)
    if norm in norm_known:
        return None  # it IS a popular package
    skel = skeleton(name)
    best = None
    for pnorm, original in norm_known.items():
        if len(pnorm) >= 4 and skeleton(pnorm) == skel:
            return original, "same name with look-alike characters or separators"
        limit = _max_edits(pnorm)
        if not limit:
            continue
        d = edit_distance(norm, pnorm, limit)
        if d <= limit and (best is None or d < best[1]):
            best = (original, d)
    if best:
        edits = "1 typo" if best[1] == 1 else f"{best[1]} typos"
        return best[0], f"{edits} away"
    return None


def _fmt_age(days: float) -> str:
    if days < 1:
        return f"{max(1, int(days * 24))} hours ago"
    return f"{int(days)} day{'s' if int(days) != 1 else ''} ago"


def assess(ecosystem: str, name: str, info: PackageInfo | None, cfg: dict) -> Verdict:
    v = Verdict(ecosystem, name, info=info)
    reg = "PyPI" if ecosystem == "pypi" else "npm"
    norm = normalize(ecosystem, name)
    allow = {normalize(ecosystem, n) for n in cfg["allow"].get(ecosystem, [])}
    deny = {normalize(ecosystem, n) for n in cfg["deny"].get(ecosystem, [])}

    if norm in deny:
        v.add("denylist", BLOCK, "on your deny list")
        return v
    if norm in allow:
        v.add("allowlist", ALLOW, "on your allow list")
        return v

    if info is None or info.exists is None:
        sev = BLOCK if cfg["on_network_error"] == "block" else WARN
        err = info.error if info else "no lookup"
        v.add("unverified", sev, f"could not reach {reg} to verify ({err})")
        return v

    lookalike = lookalike_of(ecosystem, name, cfg["popular"].get(ecosystem, []))

    if info.exists is False:
        if lookalike:
            v.add("missing", BLOCK, f"does not exist on {reg}; look-alike of '{lookalike[0]}' (hallucinated or typo)")
        else:
            v.add("missing", BLOCK, f"does not exist on {reg} (likely a hallucinated name)")
        return v

    downloads = info.weekly_downloads
    if lookalike:
        trusted = downloads is not None and downloads >= cfg["lookalike_trust_downloads"]
        msg = f"look-alike of '{lookalike[0]}' ({lookalike[1]})"
        if trusted:
            v.add("lookalike", ALLOW, msg + f", but widely used ({downloads:,}/week)")
        else:
            v.add("lookalike", BLOCK, msg)

    age = info.age_days()
    if age is not None:
        if age < cfg["block_if_newer_than_days"]:
            v.add("new", BLOCK, f"first published {_fmt_age(age)}")
        elif age < cfg["warn_if_newer_than_days"]:
            v.add("new", WARN, f"first published {_fmt_age(age)}")

    if downloads is not None and downloads < cfg["warn_if_weekly_downloads_below"]:
        v.add("unpopular", WARN, f"only {downloads:,} downloads last week")

    if info.install_scripts:
        sev = BLOCK if cfg["install_scripts"] == "block" else WARN
        if downloads is not None and downloads >= cfg["lookalike_trust_downloads"] and not lookalike:
            sev = ALLOW  # common for big native packages (esbuild, sharp, ...)
        hooks = ", ".join(sorted(info.install_scripts))
        v.add("scripts", sev, f"runs code at install time ({hooks} script)")

    if info.deprecated:
        v.add("deprecated", WARN, f"deprecated: {info.deprecated[:80]}")

    if info.sdist_only:
        v.add("sdist", ALLOW, "source-only release (setup.py runs at install)")

    return v

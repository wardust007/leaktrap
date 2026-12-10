"""Work out which packages an install command is about to fetch.

Understands pip, pip3, python -m pip, uv, uvx, pipx, poetry, npm, npx, pnpm,
yarn and bun, plus requirements files and package.json for bare installs.
"""

import json
import os
import re
import shlex
from dataclasses import dataclass
from pathlib import Path

PYPI_NAME = re.compile(r"^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)")

PIP_VALUE_OPTS = {
    "-c", "--constraint", "-i", "--index-url", "--extra-index-url",
    "-t", "--target", "--prefix", "--root", "-f", "--find-links", "--platform",
    "--python-version", "--implementation", "--abi", "--src", "--upgrade-strategy",
    "--progress-bar", "--log", "--cache-dir", "--cert", "--client-cert", "--proxy",
    "--retries", "--timeout", "--exists-action", "--trusted-host", "--global-option",
    "--config-settings", "-C", "--no-binary", "--only-binary", "--report", "--python",
    "-d", "--dest", "--group", "--extra", "-p", "--with", "--index",
}
NPM_VALUE_OPTS = {
    "--registry", "--tag", "--save-prefix", "-w", "--workspace", "--prefix",
    "--omit", "--include", "--cache", "--userconfig", "--loglevel", "-C", "--dir",
    "--filter", "--network-concurrency", "--modules-folder", "--cwd", "--call", "-c",
}
NPM_INSTALL = {"install", "i", "in", "ins", "inst", "insta", "instal", "isnt", "isnta",
               "isntal", "isntall", "add", "ci", "update", "up", "upgrade"}
NPM_EXEC = {"exec", "x", "dlx"}


@dataclass(frozen=True)
class Request:
    ecosystem: str  # "pypi" or "npm"
    name: str
    tool: str       # the command that asked for it, e.g. "pip" or "npx"


# ---------------------------------------------------------------- pip side
def pypi_name(spec: str) -> str | None:
    spec = spec.strip()
    if not spec or spec.startswith(("-", ".", "/", "~", "\\")) or "://" in spec.split("@")[0]:
        return None
    if spec.startswith(("git+", "hg+", "svn+", "bzr+", "file:")):
        return None
    if re.search(r"\.(whl|zip|tar\.gz|tgz|tar\.bz2)$", spec, re.I) or os.sep in spec or "/" in spec.split("@")[0]:
        return None
    m = PYPI_NAME.match(spec)
    return m.group(1) if m else None


def read_requirements(path: Path, seen=None) -> list:
    seen = seen or set()
    path = path.resolve()
    if path in seen or not path.is_file():
        return []
    seen.add(path)
    names = []
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.split(" #")[0].strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(("-r ", "--requirement ")):
            names += read_requirements(path.parent / line.split(None, 1)[1].strip(), seen)
            continue
        if line.startswith("-"):
            continue
        name = pypi_name(line)
        if name:
            names.append(name)
    return names


def pip_args(args: list, tool: str, cwd: Path) -> list:
    """`args` starts after the pip executable, e.g. ['install', 'requests']."""
    if not args or args[0] not in ("install", "download"):
        return []
    out, i = [], 1
    while i < len(args):
        a = args[i]
        if a in ("-r", "--requirement") and i + 1 < len(args):
            out += read_requirements(cwd / args[i + 1])
            i += 2
            continue
        if a.startswith("--requirement=") or (a.startswith("-r") and len(a) > 2):
            out += read_requirements(cwd / a.split("=", 1)[-1].removeprefix("-r"))
        elif a in ("-e", "--editable"):
            i += 2  # local/VCS project, nothing to look up
            continue
        elif a in PIP_VALUE_OPTS:
            i += 2
            continue
        elif not a.startswith("-"):
            name = pypi_name(a)
            if name:
                out.append(name)
        i += 1
    return [Request("pypi", n, tool) for n in out]


def pypi_positional(args: list, tool: str) -> list:
    """For `uv add x`, `pipx install x`, `poetry add x`, `uvx x` style commands."""
    out, i = [], 0
    while i < len(args):
        a = args[i]
        if a in PIP_VALUE_OPTS:
            i += 2
            continue
        if not a.startswith("-"):
            name = pypi_name(a)
            if name:
                out.append(Request("pypi", name, tool))
        i += 1
    return out


# ---------------------------------------------------------------- npm side
def npm_name(spec: str) -> str | None:
    spec = spec.strip()
    if not spec or spec.startswith(("-", ".", "/", "~", "\\")):
        return None
    if "@npm:" in spec:  # alias@npm:real@1.0
        spec = spec.split("@npm:", 1)[1]
    if spec.startswith("npm:"):
        spec = spec[4:]
    if spec.startswith("@"):
        m = re.match(r"^(@[a-z0-9][\w.-]*/[\w.-]+)", spec, re.I)
        return m.group(1).lower() if m else None
    if ":" in spec or "/" in spec or spec.endswith((".tgz", ".tar.gz")):
        return None  # git url, github shorthand, tarball, file:, link:, workspace:
    m = re.match(r"^([a-z0-9][\w.-]*)", spec, re.I)
    return m.group(1).lower() if m else None


def read_package_json(folder: Path) -> list:
    path = folder / "package.json"
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    names = []
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, ver in (data.get(section) or {}).items():
            ver = str(ver)
            if ver.startswith(("file:", "link:", "workspace:", "git", "http", "github:")) or "/" in ver:
                continue
            if ver.startswith("npm:"):
                name = npm_name(ver) or name
            names.append(name.lower())
    return names


def _npm_specs(args: list) -> tuple:
    specs, prefix, i = [], None, 0
    while i < len(args):
        a = args[i]
        if a in NPM_VALUE_OPTS:
            if a in ("--prefix", "-C", "--dir", "--cwd") and i + 1 < len(args):
                prefix = args[i + 1]
            i += 2
            continue
        if not a.startswith("-"):
            specs.append(a)
        i += 1
    return specs, prefix


def npm_args(args: list, tool: str, cwd: Path) -> list:
    """`args` starts after npm/pnpm/yarn/bun, e.g. ['install', 'express']."""
    if tool == "yarn" and (not args or args[0].startswith("-")):
        args = ["install"] + args  # bare `yarn` installs package.json
    if not args:
        return []
    if tool == "yarn" and args[0] == "global":
        args = args[1:]
    if args and args[0] in NPM_EXEC:
        return npx_args(args[1:], tool)
    if not args or args[0] not in NPM_INSTALL:
        return []
    specs, prefix = _npm_specs(args[1:])
    if args[0] == "ci" or not specs:
        folder = cwd / prefix if prefix else cwd
        return [Request("npm", n, tool) for n in read_package_json(folder)]
    return [Request("npm", n, tool) for n in map(npm_name, specs) if n]


def npx_args(args: list, tool: str) -> list:
    """npx / npm exec / pnpm dlx / bunx: check -p packages, else the first positional."""
    out, i = [], 0
    explicit = False
    while i < len(args):
        a = args[i]
        if a in ("-p", "--package") and i + 1 < len(args):
            explicit = True
            if npm_name(args[i + 1]):
                out.append(npm_name(args[i + 1]))
            i += 2
            continue
        if a.startswith("--package="):
            explicit = True
            if npm_name(a.split("=", 1)[1]):
                out.append(npm_name(a.split("=", 1)[1]))
        elif a == "--":
            i += 1
            if not explicit and i < len(args) and npm_name(args[i]):
                out.append(npm_name(args[i]))
            break
        elif a in NPM_VALUE_OPTS:
            i += 2
            continue
        elif not a.startswith("-"):
            if not explicit and npm_name(a):
                out.append(npm_name(a))
            break  # everything after the package is the tool's own arguments
        i += 1
    return [Request("npm", n, tool) for n in out]


# ------------------------------------------------------- dispatch by tool
def tool_name(argv0: str) -> str:
    base = os.path.basename(argv0).lower()
    for ext in (".exe", ".cmd", ".bat", ".ps1"):
        base = base.removesuffix(ext)
    if re.fullmatch(r"pip[\d.]*", base):
        return "pip"
    if re.fullmatch(r"python[\d.]*|py", base):
        return "python"
    return base


def requests_for(argv: list, cwd: Path | None = None) -> list:
    """Packages a single command line (already split into words) would fetch."""
    cwd = cwd or Path.cwd()
    if not argv:
        return []
    tool, args = tool_name(argv[0]), argv[1:]
    if tool == "python":
        # python -m pip install ...  (skip interpreter flags like -I, -u)
        while args and args[0].startswith("-") and args[0] != "-m":
            args = args[1:]
        if len(args) >= 2 and args[0] == "-m" and tool_name(args[1]) == "pip":
            return pip_args(args[2:], "pip", cwd)
        return []
    if tool == "pip":
        return pip_args(args, "pip", cwd)
    if tool == "uv":
        if args[:1] == ["pip"]:
            return pip_args(args[1:], "uv", cwd)
        if args[:1] == ["add"]:
            return pypi_positional(args[1:], "uv")
        if args[:2] == ["tool", "install"] or args[:2] == ["tool", "run"]:
            return pypi_positional(args[2:3] if len(args) > 2 else [], "uv")
        return []
    if tool == "uvx":
        rest = [a for a in args if not a.startswith("-")]
        return pypi_positional(rest[:1], "uvx")
    if tool == "pipx" and args[:1] in (["install"], ["run"]):
        rest = [a for a in args[1:] if not a.startswith("-")]
        return pypi_positional(rest[:1] if args[0] == "run" else rest, "pipx")
    if tool == "poetry" and args[:1] == ["add"]:
        return pypi_positional(args[1:], "poetry")
    if tool in ("npm", "pnpm", "yarn", "bun"):
        return npm_args(args, tool, cwd)
    if tool in ("npx", "bunx", "pnpx"):
        return npx_args(args, tool)
    return []


_SEPARATORS = re.compile(r"\|\||&&|[;|&\n]|\$\(|`")
_WRAPPERS = {"sudo", "env", "time", "nohup", "command", "exec", "xargs", "nice", "doas"}


def requests_in_shell(command: str, cwd: Path | None = None) -> list:
    """Packages a whole shell command line (as an agent would run it) would fetch."""
    found = []
    for segment in _SEPARATORS.split(command):
        try:
            words = shlex.split(segment, posix=True)
        except ValueError:
            words = segment.split()
        while words and (words[0] in _WRAPPERS or re.fullmatch(r"\w+=.*", words[0]) or words[0].startswith("-")):
            words = words[1:]
        if words and words[0] == "cd" and len(words) > 1:
            cwd = (cwd or Path.cwd()) / os.path.expanduser(words[1])
            continue
        found += requests_for(words, cwd)
    seen, unique = set(), []
    for r in found:
        if (r.ecosystem, r.name) not in seen:
            seen.add((r.ecosystem, r.name))
            unique.append(r)
    return unique

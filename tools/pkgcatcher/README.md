# 🪤 Package Catcher

**Stop AI coding agents from installing hallucinated, look-alike and booby-trapped packages.**

AI agents run `pip install` and `npm install` on package names that a language model came up with. Some of those names don't exist. Attackers watch for the names models keep inventing, register them, and wait (this is called **slopsquatting**). Others are one typo away from a popular package (**typosquatting**), and some npm packages run code the moment they are installed.

Package Catcher sits in front of every install. It switches on automatically whenever an agent (or you) runs `pip`, `npm`, `npx`, `uv`, `yarn`, `pnpm`, `pipx`, `poetry` or `bun`, checks each package on the real registry **before anything is downloaded**, blocks the risky ones, and keeps a live tally of what it caught and why.

- 🐍 PyPI and 📦 npm
- 🤖 Works with any agent through PATH shims, plus a native **Claude Code hook** that also catches `python -m pip`, chained commands and `cd x && npm i y`
- 🧾 Every decision goes to an audit log, and `pkgcatcher watch` shows a live dashboard
- 🪶 Plain Python 3.10+, **no dependencies**
- 🛡️ Read-only: it looks packages up, it never publishes or creates anything

```
────────────────────────────────────────────────────────────────
 🪤 Package Catcher  intercepted: pip install numpy pandsa
────────────────────────────────────────────────────────────────
 ✔ numpy    PyPI  looks fine
 ✖ pandsa   PyPI  look-alike of 'pandas' (1 typo away)
                  first published 1 day ago
                  only 9 downloads last week
────────────────────────────────────────────────────────────────
 checked 2 · 1 allowed · 0 warned · 1 blocked
 ✖ INSTALL BLOCKED  nothing was downloaded. If you trust it: pkgcatcher allow <name>
────────────────────────────────────────────────────────────────
```

---

## 🚀 Quick start

**1. Install it** (from this repo)

```bash
pip install "git+https://github.com/wardust007/leaktrap#subdirectory=tools/pkgcatcher"
# or, from a clone:  pip install ./tools/pkgcatcher
```

**2. See it work, safely and offline**

```bash
pkgcatcher demo
```

A simulated agent tries eight installs: a misspelled package, an invented one, a look-alike hidden next to a real package, a two-day-old npm typosquat with a `postinstall` script, and more. It runs against a fake in-memory registry, so nothing is downloaded or installed.

**3. Switch it on**

```bash
pkgcatcher install
```

This does three things:

| | What | Where |
|---|---|---|
| 🔀 | Shims named `pip`, `pip3`, `npm`, `npx`, `uv`, `uvx`, `pipx`, `poetry`, `pnpm`, `yarn`, `bun`... (only for tools you have) | `~/.pkgcatcher/bin` |
| 🛤️ | Puts that folder first on your PATH | a line in `~/.bashrc` / `~/.zshrc` |
| 🤖 | A Claude Code `PreToolUse` hook on the Bash tool | `~/.claude/settings.json` (`--project` for `./.claude/settings.json`) |

Open a new terminal. From now on every install is checked first. Use `--no-profile` or `--no-claude` to skip a step. On Windows it prints the PowerShell line that adds the shims to your PATH.

**4. Watch it live**

```bash
pkgcatcher watch     # live dashboard, refreshes as agents install
pkgcatcher stats     # one-off summary
pkgcatcher log       # audit trail, one line per package (--blocked, --json)
```

```
════════════════════════════════════════════════════════════════════
 🪤 Package Catcher  ·  live tally of every package an agent tried to install
════════════════════════════════════════════════════════════════════
 Install commands intercepted: 8   stopped: 5
 Packages inspected:           10
   ✔ ALLOWED      4  ████████████░░░░░░░░░░░░░░░░░░
   ⚠ WARNING      1  ███░░░░░░░░░░░░░░░░░░░░░░░░░░░
   ✖ BLOCKED      5  ███████████████░░░░░░░░░░░░░░░

 Why packages were caught
   does not exist (hallucinated?)        3
   brand-new package                     3
   almost no downloads                   3
   look-alike of a popular package       2
   runs install scripts                  1

 Latest catches
   12-10 03:19 ⚠ tinyjsonfmt                  PyPI first published 12 days ago; only 41 downloads last week
   12-10 03:19 ✖ react-native-secure-env      npm  does not exist on npm (likely a hallucinated name)
   12-10 03:19 ✖ expresss                     npm  look-alike of 'express' (1 typo away); first published 2 days ago
   12-10 03:19 ✖ pandsa                       PyPI look-alike of 'pandas' (1 typo away); first published 1 day ago
   12-10 03:19 ✖ fastapi-auth-middleware-pro  PyPI does not exist on PyPI (likely a hallucinated name)
   12-10 03:19 ✖ reqeusts                     PyPI does not exist on PyPI; look-alike of 'requests'
════════════════════════════════════════════════════════════════════
```

Turn it off any time with `pkgcatcher uninstall` (your log is kept).

---

## 🔍 What it checks

| Check | Default | Example reason |
|---|---|---|
| 👻 Package does not exist on the registry | **block** | `does not exist on PyPI (likely a hallucinated name)` |
| 🎭 Look-alike of a popular package (typos, swapped letters, `0`/`o`, `1`/`l`, `rn`/`m`, `-`/`_`) | **block**, unless the look-alike is itself widely used | `look-alike of 'requests' (1 typo away)` |
| 🐣 First published less than 3 days ago | **block** | `first published 2 days ago` |
| 🐥 First published less than 30 days ago | warn | `first published 12 days ago` |
| 📉 Fewer than 100 downloads last week | warn | `only 41 downloads last week` |
| 💣 npm `preinstall` / `install` / `postinstall` / `prepare` script | warn (`"block"` available) | `runs code at install time (postinstall script)` |
| 🪦 Deprecated (npm) or yanked (PyPI) | warn | `deprecated: use String.prototype.padStart()` |
| 📃 Your deny list / allow list | block / allow | `on your deny list` |

The look-alike list covers about 430 of the most-installed PyPI and npm packages, and you can add your own internal names so nobody can squat on them.

Download counts come from pypistats.org and api.npmjs.org. If those can't be reached, the other checks still run.

## 🤖 How it hooks agents

**PATH shims (any agent, any terminal).** `pkgcatcher install` puts small `pip`, `npm`, `npx`... scripts first on your PATH. When an agent runs `npm install x`, the shim checks `x`, then hands the exact same command to the real `npm`. If it blocks, the command exits with code 2 and nothing is downloaded.

**Claude Code hook (deeper).** The hook sees the whole Bash command before it runs, so it also catches `python -m pip install`, `cd app && npm i x`, `sudo pip install`, and requirements files. When it blocks, Claude is told exactly why ("look-alike of 'requests'") and to find the real package instead of retrying the guess. Any agent that supports Claude-style `PreToolUse` hooks can use `pkgcatcher hook` the same way.

**Requirements and manifests.** `pip install -r requirements.txt` (including nested `-r`), bare `npm install`, `npm ci` and `yarn` (reads `package.json`) are checked package by package.

**Agent detection.** The log records which agent ran the install when it can tell (Claude Code, Cursor, Codex, Gemini CLI, Aider, Cline, Windsurf, GitHub Actions), so `pkgcatcher log` shows who tried what.

## ⚙️ Configuration

JSON, read from `~/.pkgcatcher/config.json`, then `./pkgcatcher.json` in the project (commit it to share rules with your team), then `$PKGCATCHER_CONFIG`. Only list what you want to change:

```json
{
  "block_if_newer_than_days": 3,
  "warn_if_newer_than_days": 30,
  "warn_if_weekly_downloads_below": 100,
  "lookalike_trust_downloads": 50000,
  "install_scripts": "warn",
  "on_warning": "allow",
  "on_network_error": "allow",
  "allow":   {"pypi": ["our-internal-sdk"], "npm": []},
  "deny":    {"pypi": [], "npm": ["event-stream"]},
  "popular": {"pypi": ["our-internal-sdk"], "npm": ["@acme/ui"]},
  "pypi_url": "https://pypi.org/pypi",
  "npm_url": "https://registry.npmjs.org"
}
```

- `on_warning`: `"allow"` prints the warning and continues, `"block"` treats warnings as blocks (strict mode for CI), `"ask"` asks y/N in a terminal and makes Claude Code ask you before running.
- `on_network_error`: `"allow"` (fail open) or `"block"` (fail closed).
- Point `pypi_url` / `npm_url` at a mirror if you use one.

Quick edits: `pkgcatcher allow <name>`, `pkgcatcher deny --npm <name>`. See everything in effect with `pkgcatcher config`.

## 🧰 All commands

| Command | What it does |
|---|---|
| `pkgcatcher demo` | 🎬 watch it catch a simulated agent (offline) |
| `pkgcatcher install` / `uninstall` | 🔌 switch the shims and agent hook on / off |
| `pkgcatcher status` | 🩺 what is switched on |
| `pkgcatcher check reqeusts flask` | 🔍 check names without installing (`--npm` for npm) |
| `pkgcatcher check npm install expresss` | 🔍 check a whole command without running it |
| `pkgcatcher watch` | 📺 live dashboard |
| `pkgcatcher stats` | 📊 summary (`--json`, `--since 2026-12-01`) |
| `pkgcatcher log` | 🧾 audit trail (`--blocked`, `--json`, `-n 100`) |
| `pkgcatcher allow` / `deny <name>` | ✅ / ⛔ edit your lists |
| `pkgcatcher config` | ⚙️ settings in effect |

Files live in `~/.pkgcatcher/` (`log.jsonl`, `cache.json`, `config.json`, `bin/`). Set `PKGCATCHER_HOME` to move them.

## ⚠️ Limits

- It checks the packages you name, not every transitive dependency they pull in. Pair it with a lockfile and `npm audit` / `pip-audit`.
- An agent can still bypass PATH shims by calling an absolute path such as `/usr/bin/pip`. The Claude Code hook sees the full command and closes most of that gap.
- A clean verdict means "no red flags", not "safe". A long-lived popular package can still be compromised.

## ✅ Tests

```bash
pip install pytest
python -m pytest tools/pkgcatcher    # from the repo root; fully offline
```

## ⚖️ Responsible use

Package Catcher is defensive. It only reads public registry metadata. It never creates, publishes or reserves packages, including placeholder ones.

MIT licensed. Part of [LeakTrap](../../README.md) by Maytham Alkhailani / BlackPrompt.

"""Offline tests: no network, fake registry, temporary HOME."""

import io
import json
from datetime import datetime, timedelta, timezone

import pytest

from pkgcatcher import audit, checks, config, guard, install, parse, registry
from pkgcatcher.checks import ALLOW, BLOCK, WARN
from pkgcatcher.registry import PackageInfo, Registry


def ago(days):
    return (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()


GOOD = dict(exists=True, first_published=ago(3000), weekly_downloads=5_000_000)


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setenv("PKGCATCHER_HOME", str(tmp_path / ".pkgcatcher"))
    monkeypatch.delenv("PKGCATCHER_LOG", raising=False)
    monkeypatch.delenv("PKGCATCHER_CONFIG", raising=False)
    monkeypatch.chdir(tmp_path)
    return tmp_path


def cfg(**over):
    c = json.loads(json.dumps(config.DEFAULTS))
    c.update(over)
    return c


def fake_registry(records, c=None):
    def make(eco):
        def fetch(name, _cfg):
            rec = records.get((eco, name))
            if rec is None:
                return PackageInfo(eco, name, exists=False)
            return PackageInfo(eco, name, **rec)
        return fetch
    return Registry(c or cfg(), fetchers={"pypi": make("pypi"), "npm": make("npm")}, cache_path=None)


# ------------------------------------------------------------------ parsing
def names(reqs):
    return [(r.ecosystem, r.name) for r in reqs]


@pytest.mark.parametrize("argv,expected", [
    ("pip install requests", [("pypi", "requests")]),
    ("pip3 install -U 'requests[socks]>=2' flask==3.0", [("pypi", "requests"), ("pypi", "flask")]),
    ("python3 -m pip install -q numpy", [("pypi", "numpy")]),
    ("pip install -e . --index-url https://x.example/simple six", [("pypi", "six")]),
    ("pip install ./local.whl git+https://github.com/a/b.git", []),
    ("pip list", []),
    ("pip download leftpad-py", [("pypi", "leftpad-py")]),
    ("uv pip install httpx", [("pypi", "httpx")]),
    ("uv add fastapi uvicorn", [("pypi", "fastapi"), ("pypi", "uvicorn")]),
    ("uvx ruff check", [("pypi", "ruff")]),
    ("pipx install black", [("pypi", "black")]),
    ("poetry add pydantic", [("pypi", "pydantic")]),
    ("npm install express@4 @types/node -D", [("npm", "express"), ("npm", "@types/node")]),
    ("npm i lodash@npm:lodash-es@4", [("npm", "lodash-es")]),
    ("npm install github:user/repo ./pkg file:../x", []),
    ("npm run build", []),
    ("npx create-vite@latest my-app", [("npm", "create-vite")]),
    ("npx -p typescript tsc --init", [("npm", "typescript")]),
    ("npm exec --yes -- cowsay hi", [("npm", "cowsay")]),
    ("yarn add react", [("npm", "react")]),
    ("yarn global add serve", [("npm", "serve")]),
    ("pnpm add -D vitest", [("npm", "vitest")]),
    ("pnpm dlx degit x", [("npm", "degit")]),
    ("bun add zod", [("npm", "zod")]),
])
def test_requests_for(argv, expected):
    import shlex
    assert names(parse.requests_for(shlex.split(argv))) == expected


def test_requirements_file(isolated):
    (isolated / "base.txt").write_text("requests==2.0  # pinned\n")
    (isolated / "requirements.txt").write_text("-r base.txt\n# comment\nflask>=3\n--index-url x\n./local\n")
    assert names(parse.requests_for(["pip", "install", "-r", "requirements.txt"])) == [
        ("pypi", "requests"), ("pypi", "flask")]


def test_bare_npm_install_reads_package_json(isolated):
    (isolated / "package.json").write_text(json.dumps({
        "dependencies": {"express": "^4", "local": "file:../x", "aliased": "npm:real-pkg@1"},
        "devDependencies": {"jest": "29"}}))
    assert names(parse.requests_for(["npm", "ci"])) == [
        ("npm", "express"), ("npm", "real-pkg"), ("npm", "jest")]
    assert names(parse.requests_for(["yarn"])) == names(parse.requests_for(["npm", "install"]))


def test_shell_commands():
    cmd = "cd app && FOO=1 sudo pip install reqeusts; npm i lodahs | tee log && echo done"
    assert names(parse.requests_in_shell(cmd)) == [("pypi", "reqeusts"), ("npm", "lodahs")]
    assert parse.requests_in_shell("ls -la && git status") == []
    assert names(parse.requests_in_shell("pip install x && pip install x")) == [("pypi", "x")]


# --------------------------------------------------------------- look-alikes
@pytest.mark.parametrize("eco,name,target", [
    ("pypi", "reqeusts", "requests"),
    ("pypi", "requets", "requests"),
    ("pypi", "djang0", "django"),
    ("pypi", "pandsa", "pandas"),
    ("npm", "expresss", "express"),
    ("npm", "1odash", "lodash"),
    ("npm", "lodahs", "lodash"),
])
def test_lookalikes(eco, name, target):
    assert checks.lookalike_of(eco, name)[0] == target


@pytest.mark.parametrize("eco,name", [
    ("pypi", "requests"), ("pypi", "Scikit_Learn"), ("pypi", "six"), ("pypi", "sip"),
    ("npm", "@types/react"), ("npm", "react"), ("pypi", "python-requests"),
])
def test_not_lookalikes(eco, name):
    assert checks.lookalike_of(eco, name) is None


def test_custom_popular_names():
    assert checks.lookalike_of("pypi", "acme-billing-sdx", ["acme-billing-sdk"])[0] == "acme-billing-sdk"


def test_edit_distance():
    assert checks.edit_distance("requests", "reqeusts") == 1  # transposition
    assert checks.edit_distance("abc", "abc") == 0
    assert checks.edit_distance("kitten", "sitting") == 3


# ------------------------------------------------------------------ verdicts
def info(eco="pypi", name="x", **kw):
    base = dict(GOOD)
    base.update(kw)
    return PackageInfo(eco, name, **base)


def test_missing_package_is_blocked():
    v = checks.assess("pypi", "totally-made-up-pkg", PackageInfo("pypi", "totally-made-up-pkg", exists=False), cfg())
    assert v.decision == BLOCK and "does not exist" in v.summary


def test_new_package_blocked_then_warned():
    assert checks.assess("pypi", "freshpkg", info(first_published=ago(1)), cfg()).decision == BLOCK
    assert checks.assess("pypi", "freshpkg", info(first_published=ago(10)), cfg()).decision == WARN
    assert checks.assess("pypi", "freshpkg", info(), cfg()).decision == ALLOW


def test_lookalike_blocked_unless_widely_used():
    assert checks.assess("pypi", "reqeusts", info(weekly_downloads=12), cfg()).decision == BLOCK
    assert checks.assess("pypi", "reqeusts", info(weekly_downloads=None), cfg()).decision == BLOCK
    assert checks.assess("pypi", "reqeusts", info(weekly_downloads=10_000_000), cfg()).decision == ALLOW


def test_install_scripts():
    scripty = info("npm", weekly_downloads=500, install_scripts={"postinstall": "node x.js"})
    assert checks.assess("npm", "somepkg", scripty, cfg()).decision == WARN
    assert checks.assess("npm", "somepkg", scripty, cfg(install_scripts="block")).decision == BLOCK
    big = info("npm", install_scripts={"postinstall": "node install.js"})
    assert checks.assess("npm", "esbuildish", big, cfg()).decision == ALLOW


def test_low_downloads_and_deprecated_warn():
    assert checks.assess("npm", "quietpkg", info("npm", weekly_downloads=5), cfg()).decision == WARN
    assert checks.assess("npm", "oldpkg", info("npm", deprecated="use y"), cfg()).decision == WARN


def test_allow_and_deny_lists():
    c = cfg(allow={"pypi": ["Reqeusts"], "npm": []}, deny={"pypi": ["evil_pkg"], "npm": []})
    assert checks.assess("pypi", "reqeusts", None, c).decision == ALLOW
    assert checks.assess("pypi", "evil-pkg", info(), c).decision == BLOCK


def test_network_error_policy():
    err = PackageInfo("pypi", "x", error="timeout")
    assert checks.assess("pypi", "whatever", err, cfg()).decision == WARN
    assert checks.assess("pypi", "whatever", err, cfg(on_network_error="block")).decision == BLOCK


# --------------------------------------------------------- registry parsing
def test_pypi_parsing(monkeypatch):
    payload = {"info": {"version": "1.0"},
               "releases": {"0.1": [{"upload_time_iso_8601": "2020-01-02T00:00:00Z", "packagetype": "sdist"}],
                            "1.0": [{"upload_time_iso_8601": "2024-01-01T00:00:00Z", "packagetype": "sdist"}]},
               "urls": [{"packagetype": "sdist", "yanked": False}]}

    def fake(url, timeout):
        if "pypistats" in url:
            return {"data": {"last_week": 42}}
        return payload
    monkeypatch.setattr(registry, "_get_json", fake)
    i = registry.pypi_info("demo", cfg())
    assert i.exists and i.first_published.startswith("2020-01-02") and i.sdist_only and i.weekly_downloads == 42


def test_npm_parsing_and_404(monkeypatch):
    payload = {"time": {"created": "2021-05-05T00:00:00.000Z"}, "dist-tags": {"latest": "2.0.0"},
               "versions": {"2.0.0": {"scripts": {"postinstall": "node a.js", "test": "jest"}}}}

    def fake(url, timeout):
        if "missing" in url:
            raise registry.NotFound(url)
        if "downloads" in url:
            return {"downloads": 7}
        return payload
    monkeypatch.setattr(registry, "_get_json", fake)
    i = registry.npm_info("@scope/demo", cfg())
    assert i.install_scripts == {"postinstall": "node a.js"} and i.weekly_downloads == 7
    assert registry.npm_info("missing", cfg()).exists is False


def test_cache(tmp_path):
    calls = []

    def fetch(name, _c):
        calls.append(name)
        return PackageInfo("pypi", name, exists=True)
    r = Registry(cfg(), fetchers={"pypi": fetch, "npm": fetch}, cache_path=tmp_path / "c.json")
    r.lookup("pypi", "a")
    Registry(cfg(), fetchers={"pypi": fetch, "npm": fetch}, cache_path=tmp_path / "c.json").lookup("pypi", "a")
    assert calls == ["a"]


# ------------------------------------------------------- guard + audit log
RECORDS = {("pypi", "requests"): GOOD, ("npm", "express"): GOOD}


def test_check_command_blocks_and_logs():
    reg = fake_registry(RECORDS)
    reqs = parse.requests_for(["pip", "install", "requests", "reqeusts"])
    out = io.StringIO()
    decision, verdicts = guard.check_command(reqs, "pip install requests reqeusts", "test", cfg(), reg, stream=out)
    assert decision == BLOCK
    assert "INSTALL BLOCKED" in out.getvalue() and "reqeusts" in out.getvalue()
    events = audit.read()
    assert [e["type"] for e in events] == ["install", "package", "package"]
    assert events[2]["decision"] == BLOCK and events[2]["reasons"][0]["code"] == "missing"


def test_on_warning_block():
    reg = fake_registry({("pypi", "quietpkg"): dict(GOOD, weekly_downloads=3)})
    reqs = [parse.Request("pypi", "quietpkg", "pip")]
    d, _ = guard.check_command(reqs, "pip install quietpkg", "test", cfg(), reg, stream=io.StringIO())
    assert d == WARN
    d, _ = guard.check_command(reqs, "pip install quietpkg", "test", cfg(on_warning="block"), reg, stream=io.StringIO())
    assert d == BLOCK


def hook(command, reg):
    stdin = io.StringIO(json.dumps({"tool_name": "Bash", "tool_input": {"command": command}, "cwd": "."}))
    out, err = io.StringIO(), io.StringIO()
    code = guard.run_hook(stdin, out, err, registry=reg)
    return code, out.getvalue(), err.getvalue()


def test_claude_hook_blocks_with_reason():
    reg = fake_registry(RECORDS)
    code, _, err = hook("cd x && python -m pip install reqeusts", reg)
    assert code == guard.EXIT_BLOCKED and "look-alike of 'requests'" in err
    assert hook("npm install express", reg)[0] == 0
    assert hook("ls -la", reg) == (0, "", "")


def test_claude_hook_ask(monkeypatch, isolated):
    (isolated / "pkgcatcher.json").write_text(json.dumps({"on_warning": "ask"}))
    reg = fake_registry({("npm", "quietpkg"): dict(GOOD, weekly_downloads=3)})
    code, out, _ = hook("npm i quietpkg", reg)
    assert code == 0 and json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "ask"


# ------------------------------------------------------------ install / CLI
def test_install_and_uninstall(isolated, monkeypatch):
    monkeypatch.setattr(install, "find_real", lambda tool: "/usr/bin/" + tool if tool in ("pip", "npm") else None)
    (isolated / ".bashrc").write_text("# mine\n")
    settings = isolated / ".claude" / "settings.json"
    settings.parent.mkdir()
    settings.write_text(json.dumps({"hooks": {"PreToolUse": [{"matcher": "Edit", "hooks": [{"type": "command", "command": "other"}]}]}}))

    from pkgcatcher.cli import main
    assert main(["install"]) == 0
    assert sorted(install.status()["shims"]) == ["npm", "pip"]
    assert "pkgcatcher" in (isolated / ".bashrc").read_text()
    groups = json.loads(settings.read_text())["hooks"]["PreToolUse"]
    assert len(groups) == 2 and "pkgcatcher-hook" in groups[1]["hooks"][0]["command"]
    assert main(["install"]) == 0  # idempotent
    assert len(json.loads(settings.read_text())["hooks"]["PreToolUse"]) == 2

    assert main(["uninstall"]) == 0
    assert install.status()["shims"] == []
    assert (isolated / ".bashrc").read_text() == "# mine\n"
    assert json.loads(settings.read_text())["hooks"]["PreToolUse"] == [
        {"matcher": "Edit", "hooks": [{"type": "command", "command": "other"}]}]


def test_allow_command(isolated):
    from pkgcatcher.cli import main
    main(["allow", "my-internal-pkg"])
    main(["deny", "--npm", "bad-thing"])
    c = config.load()
    assert "my-internal-pkg" in c["allow"]["pypi"] and "bad-thing" in c["deny"]["npm"]


def test_demo_and_stats(capsys, monkeypatch, isolated):
    from pkgcatcher import demo
    from pkgcatcher.cli import main
    monkeypatch.setattr(demo.tempfile, "mkdtemp", lambda prefix: str(isolated))
    assert demo.run(fast=True, stream=io.StringIO()) == 0
    monkeypatch.setenv("PKGCATCHER_LOG", str(isolated / "log.jsonl"))
    events = audit.read()
    blocked = {e["name"] for e in events if e.get("type") == "package" and e["decision"] == BLOCK}
    assert {"reqeusts", "fastapi-auth-middleware-pro", "pandsa", "expresss", "react-native-secure-env"} <= blocked
    assert main(["stats", "--json"]) == 0
    stats = json.loads(capsys.readouterr().out)
    assert stats["block"] == 5 and stats["installs"] == 8

"""Look packages up on PyPI and npm. Read-only: nothing is ever published."""

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

from . import __version__
from .config import home

USER_AGENT = f"pkgcatcher/{__version__} (+https://github.com/wardust007/leaktrap)"
NPM_SCRIPT_HOOKS = ("preinstall", "install", "postinstall", "prepare")


@dataclass
class PackageInfo:
    ecosystem: str
    name: str
    exists: bool | None = None          # None: could not check
    first_published: str | None = None  # ISO 8601, UTC
    latest_version: str | None = None
    weekly_downloads: int | None = None
    install_scripts: dict = field(default_factory=dict)
    deprecated: str | None = None
    sdist_only: bool = False
    error: str | None = None

    def age_days(self, now=None) -> float | None:
        if not self.first_published:
            return None
        now = now or datetime.now(timezone.utc)
        first = datetime.fromisoformat(self.first_published.replace("Z", "+00:00"))
        return (now - first).total_seconds() / 86400


class NotFound(Exception):
    pass


def _get_json(url: str, timeout: float):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise NotFound(url) from None
        raise


def _iso(ts: str) -> str:
    if ts.endswith("Z"):
        ts = ts[:-1] + "+00:00"
    dt = datetime.fromisoformat(ts)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


def pypi_info(name: str, cfg: dict) -> PackageInfo:
    info = PackageInfo("pypi", name)
    timeout = cfg["timeout_seconds"]
    try:
        data = _get_json(f"{cfg['pypi_url']}/{urllib.parse.quote(name)}/json", timeout)
    except NotFound:
        info.exists = False
        return info
    except Exception as exc:  # network, TLS, bad JSON
        info.error = f"{type(exc).__name__}: {exc}"
        return info
    info.exists = True
    info.latest_version = data.get("info", {}).get("version")
    uploads = [
        f.get("upload_time_iso_8601") or f.get("upload_time")
        for files in (data.get("releases") or {}).values()
        for f in files
    ]
    uploads = [u for u in uploads if u]
    if uploads:
        info.first_published = min(_iso(u) for u in uploads)
    latest_files = data.get("urls") or []
    if latest_files and not any(f.get("packagetype") == "bdist_wheel" for f in latest_files):
        info.sdist_only = True
    if latest_files and all(f.get("yanked") for f in latest_files):
        info.deprecated = "latest release is yanked"
    try:
        stats = _get_json(f"{cfg['pypi_stats_url']}/{urllib.parse.quote(name.lower())}/recent", timeout)
        info.weekly_downloads = int(stats["data"]["last_week"])
    except Exception:
        pass  # download counts are a bonus signal; unknown is fine
    return info


def npm_info(name: str, cfg: dict) -> PackageInfo:
    info = PackageInfo("npm", name)
    timeout = cfg["timeout_seconds"]
    quoted = urllib.parse.quote(name, safe="@")
    try:
        data = _get_json(f"{cfg['npm_url']}/{quoted}", timeout)
    except NotFound:
        info.exists = False
        return info
    except Exception as exc:
        info.error = f"{type(exc).__name__}: {exc}"
        return info
    info.exists = True
    times = data.get("time") or {}
    if times.get("created"):
        info.first_published = _iso(times["created"])
    latest = (data.get("dist-tags") or {}).get("latest")
    info.latest_version = latest
    manifest = (data.get("versions") or {}).get(latest) or {}
    scripts = manifest.get("scripts") or {}
    info.install_scripts = {k: scripts[k] for k in NPM_SCRIPT_HOOKS if k in scripts}
    if manifest.get("deprecated"):
        info.deprecated = str(manifest["deprecated"])
    if not data.get("versions"):  # every version was unpublished
        info.exists = False
        return info
    try:
        stats = _get_json(f"{cfg['npm_stats_url']}/{quoted}", timeout)
        info.weekly_downloads = int(stats["downloads"])
    except Exception:
        pass
    return info


class Registry:
    """Cached registry lookups. Swap `fetchers` to test or demo offline."""

    def __init__(self, cfg: dict, fetchers=None, cache_path=None):
        self.cfg = cfg
        self.fetchers = fetchers or {"pypi": pypi_info, "npm": npm_info}
        self.cache_path = cache_path if cache_path is not None else home() / "cache.json"
        self._cache = None

    def _load_cache(self) -> dict:
        if self._cache is None:
            self._cache = {}
            if self.cache_path and self.cache_path.is_file():
                try:
                    self._cache = json.loads(self.cache_path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    self._cache = {}
        return self._cache

    def _save_cache(self):
        if not self.cache_path:
            return
        try:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            self.cache_path.write_text(json.dumps(self._cache), encoding="utf-8")
        except OSError:
            pass

    def lookup(self, ecosystem: str, name: str) -> PackageInfo:
        key = f"{ecosystem}:{name}"
        cache = self._load_cache()
        hit = cache.get(key)
        if hit and time.time() - hit["at"] < self.cfg["cache_hours"] * 3600:
            return PackageInfo(**hit["info"])
        info = self.fetchers[ecosystem](name, self.cfg)
        if info.error is None:  # never cache failures
            cache[key] = {"at": time.time(), "info": asdict(info)}
            self._save_cache()
        return info

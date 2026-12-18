"""The one-click launch: `leaktrap` alone opens the dashboard, the desktop app can re-run itself,
and other websites cannot press the dashboard's buttons."""

import json
import sys
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from leaktrap import app, cli


def test_no_command_opens_the_dashboard(monkeypatch):
    seen = {}
    monkeypatch.setattr(app, "serve", lambda port, open_browser=True: seen.update(port=port, ob=open_browser) or 0)
    assert cli.main([]) == 0
    assert seen == {"port": 8765, "ob": True}


def test_child_command_with_and_without_python(monkeypatch, tmp_path):
    monkeypatch.setattr(app, "FROZEN", False)
    assert app.leaktrap_command() == [sys.executable, "-m", "leaktrap"]
    assert app.work_dir() == app.Path.cwd()
    monkeypatch.setattr(app, "FROZEN", True)
    monkeypatch.setattr(app.Path, "home", lambda: tmp_path)
    assert app.leaktrap_command() == [sys.executable]
    assert app.work_dir() == tmp_path / "LeakTrap" and (tmp_path / "LeakTrap").is_dir()


@pytest.fixture
def dashboard():
    server = ThreadingHTTPServer(("127.0.0.1", 0), app.Handler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    yield server.server_address[1], t
    server.shutdown()
    server.server_close()


def _post(port, path, headers=None):
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=b"{}", method="POST",
                                 headers={"Content-Type": "text/plain", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def test_status_identifies_leaktrap(dashboard):
    port, _ = dashboard
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/status", timeout=5) as r:
        assert json.loads(r.read())["app"] == "leaktrap"
    assert app._already_running(port)


def test_other_websites_cannot_press_buttons(dashboard):
    port, _ = dashboard
    assert _post(port, "/api/stop", {"Origin": "https://evil.example"}) == 403
    assert _post(port, "/api/quit", {"Origin": "https://evil.example"}) == 403
    assert _post(port, "/api/stop", {"Host": f"evil.example:{port}"}) == 403
    assert _post(port, "/api/stop", {"Origin": f"http://127.0.0.1:{port}"}) == 200


def test_quit_button_stops_the_server(dashboard):
    port, thread = dashboard
    assert _post(port, "/api/quit", {"Origin": f"http://127.0.0.1:{port}"}) == 200
    thread.join(timeout=5)
    assert not thread.is_alive()

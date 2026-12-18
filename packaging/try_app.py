"""Smoke-test a built desktop app like a user would: open the dashboard, launch an attack,
get the report, press Quit.  Usage: python packaging/try_app.py <path to app binary> <port>"""
import json, os, subprocess, sys, tempfile, time, urllib.request
exe, port = os.path.abspath(sys.argv[1]), int(sys.argv[2])
home = tempfile.mkdtemp()
env = dict(os.environ, HOME=home, USERPROFILE=home)
p = subprocess.Popen([exe, "ui", "--no-browser", "--port", str(port)], cwd=os.path.abspath(os.sep), env=env)
base = f"http://127.0.0.1:{port}"
def call(path, body=None):
    req = urllib.request.Request(base + path, data=None if body is None else json.dumps(body).encode(),
                                 method="GET" if body is None else "POST", headers={"Origin": base})
    with urllib.request.urlopen(req, timeout=10) as r: return r.read()
for _ in range(60):
    try: call("/api/status"); break
    except Exception: time.sleep(1)
call("/api/run", {"target": "demo:simulated", "key": "", "free": False, "defenses": "none"})
for _ in range(300):
    st = json.loads(call("/api/status"))
    if st["status"] != "running": break
    time.sleep(1)
print("status:", st["status"], st["error"], st["results"][:1])
assert st["status"] == "done", st["log"][-15:]
assert b"<html" in call("/report").lower()[:2000]
reports = list((__import__("pathlib").Path(home) / "LeakTrap" / "results").glob("dashboard-*/report.html"))
assert reports, "report not saved in ~/LeakTrap/results"
print("report saved:", reports[0])
call("/api/quit", {})
p.wait(timeout=20)
print("quit ok, exit code", p.returncode)

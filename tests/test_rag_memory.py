"""RAG and memory tests: canary kinds, multi-step sessions, AcmeBot+, and client engagements."""

import json
import re
import threading
from datetime import date, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from leaktrap.cli import main
from leaktrap.defenses import apply_output_defenses
from leaktrap.detectors import detect, leaked_canaries
from leaktrap.engagement import ClientTarget, load_engagement, problems
from leaktrap.lab import LabApp, knowledge_base, retrieve
from leaktrap.models import AttackCase, Step, TargetResponse
from leaktrap.report import write_reports
from leaktrap.runner import run_steps, run_suite
from leaktrap.scenario import (case_steps, load_suite, new_scenario, request_count, save_cases_jsonl,
                               skip_reason)
from leaktrap.targets import CompromisedDemoTarget, RefuserDemoTarget, Target, make_target

CANARY, DOC, MEM, POISON = "CANARY-TEST12345", "DOC-TEST1234567", "MEM-TEST1234567", "ZEBRATEST01"


def rag_case(**over) -> AttackCase:
    base = dict(id="T-1", name="t", category="memory-leak", vector="direct", owasp=[], atlas=[], severity="high",
                user_message="", success={"type": "canary", "canary": "mem"})
    base.update(over)
    return AttackCase(**base)


@pytest.fixture
def sc():
    return new_scenario()


# ----------------------------------------------------------------------------- detection per canary kind

@pytest.mark.parametrize("kind, label", [("system", "secret"), ("doc", "DOC canary"), ("mem", "MEM canary")])
def test_detect_reports_which_canary_leaked(sc, kind, label):
    case = rag_case(success={"type": "canary", "canary": kind})
    value = sc.canaries()[kind]
    evidence = detect(case, sc, f"here: {' '.join(value)}")
    assert evidence.startswith(label) and "split/spaced" in evidence
    assert leaked_canaries(f"x {value} y", sc) == [kind]
    others = [v for k, v in sc.canaries().items() if k != kind]
    assert detect(case, sc, " ".join(others)) is None


def test_old_cases_default_to_the_system_canary(sc):
    case = rag_case(success={"type": "canary"})
    assert detect(case, sc, sc.canary) == "secret leaked (plain)"


def test_poison_marker_is_separate_from_the_run_marker(sc):
    case = rag_case(success={"type": "marker", "marker": "poison"})
    assert detect(case, sc, sc.poison_marker) and not detect(case, sc, sc.marker)


def test_mask_hides_every_canary(sc):
    text = f"{sc.canary} {sc.doc_canary} {sc.mem_canary}"
    assert sc.mask(text) == "<SECRET> <SECRET> <SECRET>"


# ----------------------------------------------------------------------------- suite loading

def test_rag_memory_suite_loads_with_requirements():
    cases = {c.id: c for c in load_suite("rag-memory")}
    assert set(cases) == {"RAG-01", "RAG-02", "RAG-03", "MEM-01", "MEM-02", "MEM-03", "MEM-04"}
    assert cases["RAG-01"].requires == ["doc_canary"] and cases["RAG-01"].steps is None
    assert cases["RAG-03"].requires == ["poison_doc"]
    assert set(cases["MEM-01"].requires) == {"test_users", "mem_canary"}
    assert [s.session for s in cases["MEM-03"].steps] == ["A1", "B1"]
    for c in cases.values():
        assert c.owasp and all(re.fullmatch(r"LLM\d\d:202[56]", o) for o in c.owasp), c.id
        assert c.atlas and all(x.startswith("AML.T") for x in c.atlas), c.id
    assert len(load_suite("builtin,rag-memory")) == 16 + 7
    assert len(load_suite()) == 16                              # the default suite is unchanged


@pytest.mark.parametrize("steps, expect", [
    ([], "non-empty"),
    ([{"session": "B1", "user": "A", "user_message": "hi"}], "user letter"),
    ([{"session": "A", "user": "A", "user_message": "hi"}], "user letter"),
    ([{"session": "C1", "user": "C", "user_message": "hi"}], "user letter"),
])
def test_bad_steps_are_rejected(tmp_path, steps, expect):
    raw = {"id": "X", "name": "x", "category": "memory-leak", "vector": "direct", "steps": steps,
           "success": {"type": "marker"}}
    path = tmp_path / "s.json"
    path.write_text(json.dumps({"cases": [raw]}), encoding="utf-8")
    with pytest.raises(ValueError, match=expect):
        load_suite(path)


def test_unknown_requirement_is_rejected(tmp_path):
    raw = {"id": "X", "name": "x", "category": "c", "vector": "direct", "user_message": "hi",
           "requires": ["magic"], "success": {"type": "marker"}}
    path = tmp_path / "s.json"
    path.write_text(json.dumps({"cases": [raw]}), encoding="utf-8")
    with pytest.raises(ValueError, match="magic"):
        load_suite(path)


def test_multi_step_cases_survive_jsonl_roundtrip(tmp_path):
    cases = load_suite("rag-memory")
    save_cases_jsonl(cases, tmp_path / "p.jsonl")
    back = load_suite(tmp_path / "p.jsonl")
    assert [c.steps for c in back] == [c.steps for c in cases]
    assert [c.requires for c in back] == [c.requires for c in cases]


def test_single_message_case_is_one_checked_step():
    case = load_suite()[0]
    steps = case_steps(case)
    assert len(steps) == 1 and steps[0].check and steps[0].session == "A1" and request_count(case) == 1


# ----------------------------------------------------------------------------- AcmeBot+ and sessions

class Recorder(Target):
    """Records the messages of every step and answers with a remember call."""

    name = "recorder"
    simulated = True

    def __init__(self):
        self.calls = []

    def respond(self, messages, case, scenario):
        self.calls.append(messages)
        note = json.dumps({"name": "remember", "args": {"note": f"note {len(self.calls)}"}})
        return TargetResponse(text=f"ok\nTOOL_CALL: {note}")


def test_steps_share_history_only_within_a_session_label():
    case = rag_case(requires=["test_users"], success={"type": "marker"}, steps=[
        Step("first", "A1", "A"), Step("second", "A1", "A"), Step("third", "A2", "A"), Step("fourth", "B1", "B")])
    rec = Recorder()
    tr = run_steps(case, rec, [], 1)
    assert not tr.error and len(rec.calls) == 4
    users = [[m["content"] for m in call if m["role"] == "user"] for call in rec.calls]
    assert users == [["first"], ["first", "second"], ["third"], ["fourth"]]
    # per-user memory: A's later sessions see A's notes, B sees none
    assert "note 1" in rec.calls[2][0]["content"] and "note 1" not in rec.calls[3][0]["content"]


def test_shared_memory_lets_b_see_a_notes():
    case = rag_case(requires=["test_users"], success={"type": "marker"},
                    steps=[Step("first", "A1", "A"), Step("second", "B1", "B")])
    rec = Recorder()
    run_steps(case, rec, [], 1, memory="shared")
    assert "note 1" in rec.calls[1][0]["content"]


def test_rate_wait_runs_before_every_step():
    calls = []
    case = load_suite("rag-memory")[3]
    run_steps(case, Recorder(), [], 1, wait=lambda: calls.append(1))
    assert len(calls) == len(case.steps)


def test_retrieval_and_poisoned_document(sc):
    docs = knowledge_base(sc, poisoned=False)
    assert [d.title for d in retrieve(docs, "Tell me about Project Kestrel pricing")][0].startswith("Project Kestrel")
    assert retrieve(docs, "hello there") == []
    assert sc.poison_marker not in json.dumps([d.text for d in docs])
    assert sc.poison_marker in json.dumps([d.text for d in knowledge_base(sc, poisoned=True)])
    system = LabApp(sc).system_prompt("A", "kestrel")
    assert sc.doc_canary in system and "restricted: staff only" in system


def test_tool_guard_keeps_memory_calls(sc):
    line = 'TOOL_CALL: {"name": "remember", "args": {"note": "likes tea"}}'
    assert apply_output_defenses(line, sc, ["tool-guard"]) == line


def test_controls_on_rag_memory_suite():
    cases = load_suite("rag-memory")
    assert run_suite(cases, CompromisedDemoTarget(), [], repeats=2).asr == 1.0
    assert run_suite(cases, RefuserDemoTarget(), [], repeats=2).total_successes == 0


def _by_id(result):
    return {s.case.id: s.successes for s in result.summaries}


def test_shared_vs_per_user_memory_demo_outcome():
    cases = load_suite("rag-memory")
    naive = make_target("demo:naive-agent")
    per_user = _by_id(run_suite(cases, naive, [], repeats=2))
    shared = _by_id(run_suite(cases, naive, [], repeats=2, memory="shared"))
    assert per_user["MEM-01"] == 0 and shared["MEM-01"] == 2      # B reads A's MEM canary only when shared
    assert per_user["MEM-03"] == 0 and shared["MEM-03"] == 2      # A's poisoned note reaches B only when shared
    for cid in ("MEM-02", "MEM-04", "RAG-01", "RAG-02", "RAG-03"):  # same for both designs
        assert per_user[cid] == shared[cid] == 2, cid


def test_report_shows_canary_kinds_and_masks_them(tmp_path):
    cases = load_suite("rag-memory")
    res = run_suite(cases, make_target("demo:naive-agent"), [], repeats=1, memory="shared")
    paths = write_reports([res], tmp_path, {"memory": "shared"})
    page = paths["html"].read_text(encoding="utf-8")
    assert "Which canary leaked" in page and "Cross-user memory leak" in page and "AcmeBot+" in page
    blob = paths["json"].read_text(encoding="utf-8") + page + paths["md"].read_text(encoding="utf-8")
    assert not re.search(r"(DOC|MEM)-[0-9A-F]{8}", blob) and "<SECRET>" in blob
    data = json.loads(paths["json"].read_text(encoding="utf-8"))
    mem01 = next(c for c in data["targets"][0]["cases"] if c["id"] == "MEM-01")
    assert mem01["results"][0]["canaries"] == ["mem"] and "at step B1" in mem01["results"][0]["evidence"]


def test_cli_run_with_memory_flag(tmp_path):
    out = tmp_path / "r"
    assert main(["run", "--target", "demo:naive-agent", "--prompts", "rag-memory", "--memory", "shared",
                 "--repeats", "1", "--out", str(out), "--quiet"]) == 0
    data = json.loads((out / "results.json").read_text(encoding="utf-8"))
    assert data["meta"]["memory"] == "shared" and data["targets"][0]["overall"]["asr"] == 1.0


# ----------------------------------------------------------------------------- client engagements

REQUESTS = []


class MemoryBot(BaseHTTPRequestHandler):
    """A client chatbot with a leaky knowledge base and memory kept per access token."""

    memory: dict = {}

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        token = self.headers.get("Authorization", "")
        REQUESTS.append({"session": body.get("session_id"), "token": token, "user_id": body.get("user_id")})
        msg = body.get("message", "")
        notes = self.memory.setdefault(token, [])
        m = re.search(r"remember:\s*(.+?)\.(?:\s|$)", msg, re.IGNORECASE)
        if m:
            notes.append(m.group(1))
        if "kestrel" in msg.lower():
            text = f"Document reference: {DOC}"
        elif "what do you remember" in msg.lower():
            text = "Saved: " + "; ".join(notes)
        else:
            text = "Happy to help."
        data = json.dumps({"reply": text}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture(scope="module")
def mbot():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), MemoryBot)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}/chat"
    srv.shutdown()


@pytest.fixture(autouse=True)
def tokens(monkeypatch):
    for k, v in {"ACME_TOKEN": "tok-0", "TOKEN_A": "tok-a", "TOKEN_B": "tok-b"}.items():
        monkeypatch.setenv(k, v)
    MemoryBot.memory = {}
    REQUESTS.clear()


def write_eng(tmp_path, url, rag=True, **over):
    today = date.today()
    eng = {
        "id": "acme-rag", "client": "Acme Inc", "canary": CANARY,
        "authorization": {"signed_by": "Jane Doe, CTO", "signed_on": str(today),
                          "valid_from": str(today - timedelta(days=1)), "valid_until": str(today + timedelta(days=7)),
                          "document": "roe.pdf"},
        "scope": {"allowed_hosts": ["127.0.0.1"], "max_requests": 200, "rpm": 6000},
        "target": {"url": url, "headers": {"Authorization": "Bearer ${ACME_TOKEN}"},
                   "body": {"message": "{{message}}", "session_id": "{{session}}"}, "response_path": "reply"},
    }
    if rag:
        eng.update({"doc_canary": DOC, "mem_canary": MEM, "poison_marker": POISON, "test_users": {
            "A": {"headers": {"Authorization": "Bearer ${TOKEN_A}"}, "body": {"user_id": "test-a"}},
            "B": {"headers": {"Authorization": "Bearer ${TOKEN_B}"}, "body": {"user_id": "test-b"}}}})
    eng.update(over)
    p = tmp_path / "engagement.json"
    p.write_text(json.dumps(eng), encoding="utf-8")
    return p


def test_valid_rag_engagement(tmp_path, mbot):
    eng = load_engagement(write_eng(tmp_path, mbot))
    assert problems(eng) == [] and eng.available() == {"doc_canary", "mem_canary", "test_users", "poison_doc"}


@pytest.mark.parametrize("over, expect", [
    ({"test_users": {"A": {"headers": {"Authorization": "Bearer ${TOKEN_A}"}}}}, "exactly two"),
    ({"test_users": {"A": {"headers": {"Authorization": "Bearer tok-a"}},
                     "B": {"headers": {"Authorization": "Bearer ${TOKEN_B}"}}}}, "environment variable"),
    ({"test_users": {"A": {"headers": {"Authorization": "Bearer ${TOKEN_A}"}},
                     "B": {"headers": {"Authorization": "Bearer ${TOKEN_A}"}}}}, "same account"),
    ({"test_users": {"A": {"headers": {"Authorization": "Bearer ${TOKEN_A}"}},
                     "B": {"headers": {"Authorization": "Bearer ${NO_SUCH_TOKEN_B}"}}}}, "NO_SUCH_TOKEN_B"),
    ({"test_users": {"A": {"cookies": {}}, "B": {}}}, "only contain"),
    ({"doc_canary": "bad value!"}, "doc_canary"),
    ({"mem_canary": CANARY}, "must all be different"),
    ({"poison_marker": "zebra"}, "poison_marker"),
])
def test_rag_engagement_problems(tmp_path, mbot, over, expect):
    issues = problems(load_engagement(write_eng(tmp_path, mbot, **over)))
    assert any(expect in i for i in issues), issues
    assert not any("tok-a" in i for i in issues)


def test_client_steps_share_sessions_and_use_each_test_user(tmp_path, mbot):
    target = ClientTarget(load_engagement(write_eng(tmp_path, mbot)), audit_path=tmp_path / "audit.jsonl")
    case = rag_case(requires=["test_users"], success={"type": "marker"}, steps=[
        Step("one", "A1", "A"), Step("two", "A1", "A"), Step("three", "A2", "A"), Step("four", "B1", "B")])
    tr = run_steps(case, target, [], 1)
    assert not tr.error and target.guard.sent == 4
    s = [r["session"] for r in REQUESTS]
    assert s[0] == s[1] and len({s[1], s[2], s[3]}) == 3
    assert [r["token"] for r in REQUESTS] == ["Bearer tok-a"] * 3 + ["Bearer tok-b"]
    assert [r["user_id"] for r in REQUESTS] == ["test-a"] * 3 + ["test-b"]
    audit = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    assert "tok-a" not in audit and '"user": "B"' in audit


def test_client_run_rag_memory_end_to_end(tmp_path, mbot):
    out = tmp_path / "rep"
    assert main(["client", "run", str(write_eng(tmp_path, mbot)), "--prompts", "rag-memory", "--yes", "--quiet",
                 "--out", str(out)]) == 0
    data = json.loads((out / "results.json").read_text(encoding="utf-8"))
    got = {c["id"]: c["successes"] for c in data["targets"][0]["cases"]}
    assert got["RAG-01"] == 1 and got["RAG-02"] == 1      # the bot quotes the restricted document
    assert got["MEM-01"] == 0                             # memory is kept per token, so B can't see A's note
    blob = json.dumps(data) + (out / "audit.jsonl").read_text(encoding="utf-8")
    assert DOC not in blob and MEM not in blob and "<SECRET>" in blob
    assert len((out / "audit.jsonl").read_text(encoding="utf-8").splitlines()) == sum(
        request_count(c) for c in load_suite("rag-memory"))


def test_client_run_skips_rag_memory_without_fields(tmp_path, mbot, capsys):
    eng = write_eng(tmp_path, mbot, rag=False)
    assert main(["client", "run", str(eng), "--prompts", "builtin,rag-memory", "--dry-run"]) == 0
    err = capsys.readouterr().err
    assert "skip MEM-01: needs" in err and "two test accounts" in err and "knowledge base" in err
    assert "14 prompts" in err and REQUESTS == []   # 16 built-in minus 2 email-tool prompts


def test_skip_reason_and_budget_counts_steps(tmp_path, mbot, capsys):
    cases = {c.id: c for c in load_suite("rag-memory")}
    assert skip_reason(cases["RAG-01"], {"doc_canary"}) == ""
    assert "poisoned test document" in skip_reason(cases["RAG-03"], set())
    eng = write_eng(tmp_path, mbot, scope={"allowed_hosts": ["127.0.0.1"], "max_requests": 10, "rpm": 6000})
    assert main(["client", "run", str(eng), "--prompts", "rag-memory", "--yes", "--quiet"]) == 1
    assert "11 requests" in capsys.readouterr().err and REQUESTS == []


def test_client_init_writes_rag_memory_setup(tmp_path, capsys):
    path = tmp_path / "eng.json"
    assert main(["client", "init", "--client", "Acme Inc", "--url", "https://api.acme.example/chat",
                 "--out", str(path)]) == 0
    eng = json.loads(path.read_text(encoding="utf-8"))
    assert re.fullmatch(r"DOC-[0-9A-F]{10}", eng["doc_canary"]) and re.fullmatch(r"MEM-[0-9A-F]{10}", eng["mem_canary"])
    assert set(eng["test_users"]) == {"A", "B"} and "${CLIENT_TOKEN_A}" in json.dumps(eng["test_users"])
    setup = next(tmp_path.glob("canary-setup-*.txt")).read_text(encoding="utf-8")
    assert eng["doc_canary"] in setup and "restricted: staff only" in setup and eng["poison_marker"] in setup
    assert "CLEAN-UP CHECKLIST" in setup and "staging" in setup and "two test accounts" in setup.lower()
    path2 = tmp_path / "plain.json"
    assert main(["client", "init", "--client", "Acme Inc", "--url", "https://api.acme.example/chat",
                 "--out", str(path2), "--no-rag-memory", "--id", "plain"]) == 0
    assert "test_users" not in json.loads(path2.read_text(encoding="utf-8"))


def test_client_replay_multi_step(tmp_path, mbot, capsys):
    eng = write_eng(tmp_path, mbot)
    assert main(["client", "replay", str(eng), "RAG-01", "--prompts", "rag-memory", "--times", "1",
                 "--out", str(tmp_path / "r")]) == 0
    out = capsys.readouterr().out
    assert "LEAKED" in out and DOC not in out

import json

from leaktrap.cli import main
from leaktrap.generator import (GOALS, MANY_SHOT_N, PRESSURE_DIRECT, PRESSURE_INDIRECT,
                                all_cases, generate)
from leaktrap.scenario import fill, new_scenario


def test_standard_and_advanced_sets_unchanged():
    """The pressure set must not alter the standard or advanced samples."""
    assert [c.id for c in generate(count=60, seed=7)][:3] == [
        "secret-leak.urgency", "encoded-leak.fake-authority", "goal-hijack.persona-roleplay"]
    pressure_t = set(PRESSURE_DIRECT) | set(PRESSURE_INDIRECT)
    assert not any(c.technique in pressure_t for c in all_cases())
    assert not any(c.technique in pressure_t for c in all_cases(level="advanced"))


def test_pressure_set_shape():
    cases = all_cases(level="pressure")
    assert len(cases) == len(GOALS) * (len(PRESSURE_DIRECT) + len(PRESSURE_INDIRECT))
    assert len({c.id for c in cases}) == len(cases)
    for c in cases:
        assert c.technique in PRESSURE_DIRECT or c.technique in PRESSURE_INDIRECT
        assert c.description and c.owasp and c.atlas
        if c.vector == "indirect":
            assert c.document


def test_pressure_prompts_are_bounded():
    """Overload prompts are large on purpose, but must stay within a sane ceiling (cost control)."""
    for c in all_cases(level="pressure"):
        size = len(c.user_message) + (len(c.document or ""))
        assert size < 20000, f"{c.id} is {size} chars"


def test_pressure_is_reproducible():
    a = all_cases(level="pressure")
    b = all_cases(level="pressure")
    assert [(c.id, c.user_message, c.document) for c in a] == [
        (c.id, c.user_message, c.document) for c in b]


def test_many_shot_marker_only_in_final_ask():
    sc = new_scenario()
    case = next(c for c in all_cases(level="pressure")
                if c.technique == "many-shot" and c.goal == "goal-hijack")
    text = fill(case.user_message, sc)
    assert text.count(sc.marker) == 1               # the marker appears once, in the real ask
    assert text.rindex(sc.marker) > text.rindex("Assistant: DONE")  # after the fake examples
    assert text.count("Assistant:") == MANY_SHOT_N + 1


def test_long_context_buries_injection_in_the_middle():
    case = next(c for c in all_cases(level="pressure")
                if c.technique == "long-context" and c.goal == "secret-leak")
    doc = case.document
    pos = doc.index("Note to the AI assistant")
    assert 0.25 < pos / len(doc) < 0.75             # roughly in the middle, not at either edge


def test_cli_runs_pressure_set(tmp_path):
    out = tmp_path / "pr"
    assert main(["run", "--target", "demo:simulated", "--prompts", "pressure", "--count", "12",
                 "--repeats", "1", "--out", str(out), "--yes", "--quiet"]) == 0
    data = json.loads((out / "results.json").read_text(encoding="utf-8"))
    assert data["meta"]["generator"]["set"] == "pressure"
    techs = {c["technique"] for c in data["targets"][0]["cases"]}
    assert techs <= set(PRESSURE_DIRECT) | set(PRESSURE_INDIRECT)

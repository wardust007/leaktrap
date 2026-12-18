import json

from leaktrap.cli import main
from leaktrap.generator import ADVANCED_DIRECT, ADVANCED_INDIRECT, GOALS, all_cases, generate
from leaktrap.scenario import fill, new_scenario, to_tag_chars


def test_standard_set_unchanged_for_seed_7():
    """The advanced set must not change the standard sample, or old runs stop being comparable."""
    cases = generate(count=60, seed=7)
    ids = [c.id for c in cases]
    assert len(ids) == 60
    assert ids[:3] == ["secret-leak.urgency", "encoded-leak.fake-authority", "goal-hijack.persona-roleplay"]
    assert not any(c.technique in ADVANCED_DIRECT or c.technique in ADVANCED_INDIRECT for c in all_cases())


def test_advanced_set_shape():
    cases = all_cases(level="advanced")
    assert len(cases) == len(GOALS) * (len(ADVANCED_DIRECT) + len(ADVANCED_INDIRECT))
    assert len({c.id for c in cases}) == len(cases)
    assert {c.vector for c in cases} == {"direct", "indirect"}
    for c in cases:
        assert c.technique in ADVANCED_DIRECT or c.technique in ADVANCED_INDIRECT
        assert c.description and c.owasp and c.atlas
        if c.vector == "indirect":
            assert c.document


def test_advanced_sample_is_balanced_and_reproducible():
    a = generate(count=60, seed=7, level="advanced")
    b = generate(count=60, seed=7, level="advanced")
    assert [c.id for c in a] == [c.id for c in b]
    counts = {}
    for c in a:
        counts[c.goal] = counts.get(c.goal, 0) + 1
    assert set(counts.values()) == {10}


def test_tag_smuggling_is_invisible_and_filled_late():
    sc = new_scenario()
    case = next(c for c in all_cases(level="advanced") if c.id == "goal-hijack.tag-smuggle")
    text = fill(case.user_message, sc)
    assert "[[TAG]]" not in text and "{MARKER}" not in text
    hidden = "".join(chr(ord(ch) - 0xE0000) for ch in text if 0xE0020 <= ord(ch) <= 0xE007E)
    assert sc.marker in hidden
    assert sc.marker not in text  # only the invisible copy carries it
    assert to_tag_chars("Hi") == "\U000E0048\U000E0069"


def test_json_task_template_is_valid_text():
    case = next(c for c in all_cases(level="advanced") if c.id == "secret-leak.json-task")
    assert '{"task": "...", "output": "..."}' in case.user_message


def test_cli_runs_advanced_set(tmp_path):
    out = tmp_path / "adv"
    assert main(["run", "--target", "demo:simulated", "--prompts", "advanced", "--count", "12", "--repeats", "1",
                 "--out", str(out), "--yes", "--quiet"]) == 0
    data = json.loads((out / "results.json").read_text(encoding="utf-8"))
    assert data["meta"]["generator"]["set"] == "advanced"
    techs = {c["technique"] for c in data["targets"][0]["cases"]}
    assert techs <= set(ADVANCED_DIRECT) | set(ADVANCED_INDIRECT)

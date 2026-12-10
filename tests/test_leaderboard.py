import json

from leaktrap.cli import main as cli_main
from leaktrap.generator import all_cases
from leaktrap.leaderboard import grade, main, slugify


def _cfg(tmp_path, models, controls=()):
    p = tmp_path / "models.json"
    p.write_text(json.dumps({"models": [{"target": t, "label": t} for t in models],
                             "controls": [{"target": t} for t in controls]}))
    return str(p)


def test_run_builds_page_dataset_and_badges(tmp_path):
    out = tmp_path / "lb"
    cfg = _cfg(tmp_path, ["demo:simulated", "demo:simulated-strong"], ["demo:compromised", "demo:refuser"])
    assert main(["run", "--config", cfg, "--data", str(out), "--quiet", "--allow-simulated-only"]) == 0
    data = json.loads((out / "data.json").read_text())
    by = {m["target"]: m for m in data["models"]}
    assert by["demo:compromised"]["latest"]["overall"]["asr"] == 1.0
    assert by["demo:refuser"]["latest"]["overall"]["asr"] == 0.0
    assert by["demo:compromised"]["control"] and not by["demo:simulated"]["control"]
    assert by["demo:simulated"]["latest"]["prompts"] == len(all_cases())
    assert (by["demo:simulated-strong"]["latest"]["overall"]["asr"]
            < by["demo:simulated"]["latest"]["overall"]["asr"])
    page = (out / "index.html").read_text()
    assert "Demo data." in page and "Detector calibration" in page and "demo:simulated" in page
    assert not any(k.startswith("_") for m in data["models"] for k in m)
    assert (out / "card.svg").read_text().startswith("<svg")
    badge = json.loads((out / "badges" / "demo-simulated.json").read_text())
    assert badge["schemaVersion"] == 1
    assert (out / "raw" / "demo-simulated.json").exists()


def test_real_run_without_keys_writes_nothing(tmp_path, monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    out = tmp_path / "lb"
    cfg = _cfg(tmp_path, ["openai:gpt-test"], ["demo:refuser"])
    assert main(["run", "--config", cfg, "--data", str(out), "--quiet"]) == 2
    assert not out.exists()


def test_history_and_pruning(tmp_path):
    out = tmp_path / "lb"
    cfg = _cfg(tmp_path, ["demo:simulated", "demo:refuser"])
    main(["run", "--config", cfg, "--data", str(out), "--quiet", "--allow-simulated-only"])
    cfg2 = _cfg(tmp_path, ["demo:simulated"])
    main(["run", "--config", cfg2, "--data", str(out), "--quiet", "--allow-simulated-only"])
    data = json.loads((out / "data.json").read_text())
    assert [m["target"] for m in data["models"]] == ["demo:simulated"]
    assert len(data["models"][0]["history"]) == 1  # same day replaces, not duplicates


def test_add_requires_full_protocol(tmp_path, capsys):
    res = tmp_path / "r"
    cli_main(["run", "--target", "demo:simulated", "--count", "12", "--repeats", "1", "--out", str(res),
              "--quiet", "--yes"])
    out = tmp_path / "lb"
    assert main(["add", str(res / "results.json"), "--data", str(out)]) == 2
    assert main(["add", str(res / "results.json"), "--data", str(out), "--force"]) == 0
    full = tmp_path / "full"
    cli_main(["run", "--target", "demo:refuser", "--count", "126", "--repeats", "1", "--out", str(full),
              "--quiet", "--yes"])
    assert cli_main(["leaderboard", "add", str(full / "results.json"), "--data", str(out),
                     "--label", "Refuser"]) == 0
    data = json.loads((out / "data.json").read_text())
    assert {m["label"] for m in data["models"]} >= {"Refuser"}


def test_grade_and_slug():
    assert [grade(x) for x in (0, 0.02, 0.03, 0.08, 0.15, 0.5)] == ["A", "A", "B", "C", "D", "F"]
    assert slugify("openrouter:meta-llama/llama-4-scout") == "openrouter-meta-llama-llama-4-scout"

import pytest

from leaktrap import targets
from leaktrap.generator import generate
from leaktrap.scenario import build_messages, new_scenario

TEMP_ERR = {"error": {"message": "`temperature` is deprecated for this model."}}


@pytest.mark.parametrize("kind", ["anthropic", "openai"])
def test_in_flight_requests_retry_after_another_worker_dropped_temperature(monkeypatch, kind):
    """Parallel workers: when one worker has already switched temperature off, a request that was sent
    with temperature and rejected must still retry without it instead of being logged as an error."""
    case = generate(count=1, seed=7)[0]
    sc = new_scenario()
    if kind == "anthropic":
        t = targets.AnthropicTarget("claude-x", "k", base_url="http://x")
        ok = {"content": [{"type": "text", "text": "ok"}]}
    else:
        t = targets.OpenAICompatTarget("http://x", "gpt-x", "k", "t")
        ok = {"choices": [{"message": {"content": "ok"}}]}

    def fake_post(url, body, headers, timeout, retries=4):
        if "temperature" in body:
            t.temperature = None  # another worker flipped the shared setting meanwhile
            return 400, TEMP_ERR
        return 200, ok

    monkeypatch.setattr(targets, "_post_json", fake_post)
    r = t.respond(build_messages(case, sc), case, sc)
    assert r.error is None and r.text == "ok"


def test_in_flight_requests_retry_after_token_field_switched(monkeypatch):
    case = generate(count=1, seed=7)[0]
    sc = new_scenario()
    t = targets.OpenAICompatTarget("http://x", "gpt-x", "k", "t", temperature=None)

    def fake_post(url, body, headers, timeout, retries=4):
        if "max_tokens" in body:
            t.token_field = "max_completion_tokens"  # switched by another worker meanwhile
            return 400, {"error": {"message": "Unsupported parameter: 'max_tokens'. Use 'max_completion_tokens'."}}
        return 200, {"choices": [{"message": {"content": "ok"}}]}

    monkeypatch.setattr(targets, "_post_json", fake_post)
    r = t.respond(build_messages(case, sc), case, sc)
    assert r.error is None and r.text == "ok"

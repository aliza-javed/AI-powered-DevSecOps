"""AI-layer tests with a fake Anthropic client (no network, no API key needed)."""
import json
from types import SimpleNamespace

import anthropic
import httpx

from src.ai.analyzer import analyze
from src.ai.false_positive import ai_filter, rule_based_filter
from src.ai.fix_suggester import code_context, suggest_fixes
from src.ai.llm import LLM, redact
from src.normalizer.schema import Finding, Severity


class FakeMessages:
    def __init__(self, responder):
        self.responder = responder
        self.calls = []

    def create(self, **kw):
        self.calls.append(kw)
        out = self.responder(kw)
        if isinstance(out, Exception):
            raise out
        stop, payload = out
        return SimpleNamespace(stop_reason=stop, stop_details=None,
                               content=[SimpleNamespace(type="text", text=json.dumps(payload))])


def fake_llm(responder) -> tuple[LLM, FakeMessages]:
    msgs = FakeMessages(responder)
    client = SimpleNamespace(beta=SimpleNamespace(messages=msgs))
    llm = LLM(client=client)
    llm.enabled = True
    return llm, msgs


def mk(**kw) -> Finding:
    base = dict(engine="zap", rule_id="1", title="t", location="http://x/a", severity=Severity.MEDIUM)
    base.update(kw)
    return Finding(**base)


def test_redact_secrets():
    out = redact("Authorization: Bearer abc.def.ghi password=hunter22 AKIAABCDEFGHIJKLMNOP")
    assert "hunter22" not in out and "abc.def.ghi" not in out and "AKIA" not in out
    assert len(redact("x" * 5000, 100)) < 120


def test_rule_based_filter():
    test_file = mk(engine="semgrep", location="tests/test_x.py", severity=Severity.LOW)
    real = mk(engine="semgrep", location="app/db.py", severity=Severity.LOW)
    rule_based_filter([test_file, real])
    assert test_file.false_positive and not real.false_positive


def test_ai_filter_respects_confidence_threshold():
    a, b = mk(rule_id="a"), mk(rule_id="b")
    llm, msgs = fake_llm(lambda kw: ("end_turn", {"verdicts": [
        {"id": a.id, "is_false_positive": True, "confidence": 0.95, "reason": "placeholder value"},
        {"id": b.id, "is_false_positive": True, "confidence": 0.4, "reason": "unsure"},
    ]}))
    assert ai_filter([a, b], llm) == 1
    assert a.false_positive and "placeholder" in a.false_positive_reason
    assert not b.false_positive
    call = msgs.calls[0]
    assert call["model"] == "claude-opus-5-5"
    assert call["output_config"]["format"]["type"] == "json_schema"
    assert "<finding>" in call["messages"][0]["content"]


def test_analyze_sets_adjusted_severity():
    f = mk()
    llm, _ = fake_llm(lambda kw: ("end_turn", {"analyses": [{
        "id": f.id, "summary": "s", "risk_explanation": "r",
        "adjusted_severity": "high", "severity_reason": "login page"}]}))
    assert analyze([f], {"page_count": 3}, llm) == 1
    assert f.effective_severity == Severity.HIGH and f.severity == Severity.MEDIUM


def test_refusal_and_bad_output_keep_raw_results():
    f = mk()
    llm, _ = fake_llm(lambda kw: ("refusal", {}))
    assert analyze([f], None, llm) == 0 and f.ai is None
    llm, _ = fake_llm(lambda kw: ("end_turn", {"wrong": "shape"}))
    assert analyze([f], None, llm) == 0 and f.ai is None


def test_auth_error_disables_ai():
    req = httpx.Request("POST", "https://api.anthropic.com/v1/messages")
    err = anthropic.AuthenticationError("bad key", response=httpx.Response(401, request=req), body=None)
    llm, msgs = fake_llm(lambda kw: err)
    assert ai_filter([mk(rule_id="a"), mk(rule_id="b")], llm) == 0
    assert llm.enabled is False and len(msgs.calls) == 1


def test_gemini_provider_falls_back_on_busy_model(monkeypatch):
    from src.ai import llm as llm_mod
    f = mk()
    payload = {"analyses": [{"id": f.id, "summary": "s", "risk_explanation": "r",
                             "adjusted_severity": "low", "severity_reason": "x"}]}
    calls = []

    def fake_post(url, json, headers, timeout):
        calls.append(url)
        if "busy-model" in url:
            return httpx.Response(503, json={"error": {"message": "high demand"}})
        return httpx.Response(200, json={"candidates": [{"finishReason": "STOP",
                              "content": {"parts": [{"text": __import__("json").dumps(payload)}]}}]})

    monkeypatch.setattr(llm_mod.httpx, "post", fake_post)
    llm = LLM()
    llm.provider, llm.enabled = "gemini", True
    llm.settings = llm.settings.model_copy(update={
        "gemini_api_key": "test", "gemini_models": "busy-model,good-model", "gemini_min_interval_s": 0})
    assert analyze([f], None, llm) == 1
    assert f.effective_severity == Severity.LOW
    assert "busy-model" in calls[0] and "good-model" in calls[1]


def test_fixes_shared_across_same_rule():
    a = mk(location="http://x/1", severity=Severity.MEDIUM)
    b = mk(location="http://x/2", severity=Severity.MEDIUM)
    llm, msgs = fake_llm(lambda kw: ("end_turn", {"explanation": "add header", "patch": "x", "language": "nginx"}))
    assert suggest_fixes([a, b], None, llm) == 2
    assert len(msgs.calls) == 1 and a.fix == b.fix


def test_missing_credentials_disables_ai():
    err = TypeError('"Could not resolve authentication method. Expected one of api_key, auth_token..."')
    llm, msgs = fake_llm(lambda kw: err)
    f = mk()
    assert analyze([f, mk(rule_id="b")], None, llm) == 0
    assert llm.enabled is False and len(msgs.calls) == 1 and f.ai is None


def test_fix_suggester_includes_code(tmp_path):
    src = tmp_path / "db.py"
    src.write_text("\n".join(f"line{i}" for i in range(1, 51)))
    f = mk(engine="semgrep", location="db.py", line=25, severity=Severity.HIGH)
    assert "   25 | line25" in code_context(f, tmp_path)
    llm, msgs = fake_llm(lambda kw: ("end_turn", {"explanation": "use params", "patch": "-a\n+b", "language": "diff"}))
    low = mk(rule_id="low", severity=Severity.LOW)
    assert suggest_fixes([f, low], tmp_path, llm) == 1
    assert f.fix.patch == "-a\n+b" and low.fix is None
    assert "<code" in msgs.calls[0]["messages"][0]["content"]

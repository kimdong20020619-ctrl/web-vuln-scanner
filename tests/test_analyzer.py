from webscan import analyzer as analyzer_module
from webscan.analyzer import Analyzer
from webscan.models import Alert, Verdict


def make_alert(confidence="Medium"):
    return Alert(
        name="SQL Injection", risk="High", confidence=confidence,
        url="http://juice-shop:3000/rest/products/search", param="q",
        evidence="' OR 1=1--", description="설명", solution="파라미터화된 쿼리를 사용하세요",
    )


def test_high_confidence_alert_skips_llm_and_is_confirmed(monkeypatch):
    called = []

    def fake_chat(model, messages):
        called.append((model, messages))
        return {"message": {"content": "{}"}}

    monkeypatch.setattr(analyzer_module.ollama, "chat", fake_chat)

    result = Analyzer(model="llama3").analyze([make_alert(confidence="High")])[0]

    assert result.verdict == Verdict.CONFIRMED
    assert called == []


def test_confirmed_confidence_alert_skips_llm(monkeypatch):
    def fake_chat(model, messages):
        raise AssertionError("LLM이 호출되면 안 됨")

    monkeypatch.setattr(analyzer_module.ollama, "chat", fake_chat)

    result = Analyzer(model="llama3").analyze([make_alert(confidence="Confirmed")])[0]

    assert result.verdict == Verdict.CONFIRMED
    assert result.fix_suggestion == "파라미터화된 쿼리를 사용하세요"


def test_medium_confidence_alert_parses_real_risk_verdict(monkeypatch):
    def fake_chat(model, messages):
        return {"message": {"content": '{"verdict": "REAL_RISK", "reasoning": "이유", "fix_suggestion": "조치"}'}}

    monkeypatch.setattr(analyzer_module.ollama, "chat", fake_chat)

    result = Analyzer(model="llama3").analyze([make_alert(confidence="Medium")])[0]

    assert result.verdict == Verdict.REAL_RISK
    assert result.reasoning == "이유"
    assert result.fix_suggestion == "조치"


def test_low_confidence_alert_parses_false_positive_verdict(monkeypatch):
    def fake_chat(model, messages):
        return {"message": {"content": '{"verdict": "LIKELY_FALSE_POSITIVE", "reasoning": "이유", "fix_suggestion": ""}'}}

    monkeypatch.setattr(analyzer_module.ollama, "chat", fake_chat)

    result = Analyzer(model="llama3").analyze([make_alert(confidence="Low")])[0]

    assert result.verdict == Verdict.LIKELY_FALSE_POSITIVE


def test_malformed_json_response_is_undetermined(monkeypatch):
    def fake_chat(model, messages):
        return {"message": {"content": "이건 JSON이 아님"}}

    monkeypatch.setattr(analyzer_module.ollama, "chat", fake_chat)

    result = Analyzer(model="llama3").analyze([make_alert(confidence="Medium")])[0]

    assert result.verdict == Verdict.UNDETERMINED
    assert "판정 불가" in result.reasoning
    assert "이건 JSON이 아님" in result.reasoning


def test_unexpected_verdict_value_is_undetermined(monkeypatch):
    def fake_chat(model, messages):
        return {"message": {"content": '{"verdict": "MAYBE", "reasoning": "x", "fix_suggestion": "y"}'}}

    monkeypatch.setattr(analyzer_module.ollama, "chat", fake_chat)

    result = Analyzer(model="llama3").analyze([make_alert(confidence="Medium")])[0]

    assert result.verdict == Verdict.UNDETERMINED
    assert '{"verdict": "MAYBE"' in result.reasoning


def test_ollama_call_failure_is_undetermined_without_raw_response(monkeypatch):
    def fake_chat(model, messages):
        raise ConnectionError("Ollama에 연결할 수 없음")

    monkeypatch.setattr(analyzer_module.ollama, "chat", fake_chat)

    result = Analyzer(model="llama3").analyze([make_alert(confidence="Medium")])[0]

    assert result.verdict == Verdict.UNDETERMINED
    assert "판정 불가" in result.reasoning
    assert "LLM 원본 응답" not in result.reasoning

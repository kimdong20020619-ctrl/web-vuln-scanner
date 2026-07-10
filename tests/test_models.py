from webscan.models import Alert, AnalyzedAlert, Verdict


def test_alert_holds_all_fields():
    a = Alert(
        name="XSS", risk="Medium", confidence="Low",
        url="http://juice-shop:3000/search", param="q",
        evidence="<script>alert(1)</script>", description="설명", solution="해결책",
    )
    assert a.name == "XSS"
    assert a.risk == "Medium"
    assert a.confidence == "Low"
    assert a.url == "http://juice-shop:3000/search"
    assert a.param == "q"
    assert a.evidence == "<script>alert(1)</script>"
    assert a.description == "설명"
    assert a.solution == "해결책"


def test_analyzed_alert_holds_all_fields():
    a = Alert(
        name="XSS", risk="Medium", confidence="Low",
        url="http://juice-shop:3000/search", param="q",
        evidence="<script>", description="설명", solution="해결책",
    )
    r = AnalyzedAlert(alert=a, verdict=Verdict.REAL_RISK, reasoning="이유", fix_suggestion="조치")
    assert r.alert is a
    assert r.verdict == Verdict.REAL_RISK
    assert r.reasoning == "이유"
    assert r.fix_suggestion == "조치"

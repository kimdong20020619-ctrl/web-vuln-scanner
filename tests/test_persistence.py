from webscan.models import Alert, AnalyzedAlert, Verdict
from webscan.persistence import load_alerts, load_analyzed, save_alerts, save_analyzed


def test_save_and_load_alerts_roundtrip(tmp_path):
    alerts = [
        Alert(
            name="XSS", risk="Medium", confidence="Low",
            url="http://juice-shop:3000/search", param="q",
            evidence="<script>", description="설명", solution="해결책",
        )
    ]
    path = tmp_path / "alerts.json"

    save_alerts(alerts, str(path))
    loaded = load_alerts(str(path))

    assert loaded == alerts


def test_save_and_load_analyzed_roundtrip(tmp_path):
    alert = Alert(
        name="SQL Injection", risk="High", confidence="Medium",
        url="http://juice-shop:3000/rest/products/search", param="q",
        evidence="' OR 1=1--", description="설명", solution="해결책",
    )
    results = [AnalyzedAlert(alert=alert, verdict=Verdict.REAL_RISK, reasoning="이유", fix_suggestion="조치")]
    path = tmp_path / "analyzed.json"

    save_analyzed(results, str(path))
    loaded = load_analyzed(str(path))

    assert loaded == results

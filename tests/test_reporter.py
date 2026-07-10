from webscan.models import Alert, AnalyzedAlert, Verdict
from webscan.reporter import HtmlReporter


def make_result(verdict, name="SQL Injection", reasoning="이유", fix="조치"):
    alert = Alert(
        name=name, risk="High", confidence="Medium",
        url="http://juice-shop:3000/rest/products/search", param="q",
        evidence="' OR 1=1--", description="설명", solution="기본 해결책",
    )
    return AnalyzedAlert(alert=alert, verdict=verdict, reasoning=reasoning, fix_suggestion=fix)


def test_html_reporter_writes_file_with_summary_and_badges(tmp_path):
    output_file = tmp_path / "report.html"
    results = [
        make_result(Verdict.CONFIRMED),
        make_result(Verdict.REAL_RISK, name="XSS"),
        make_result(Verdict.LIKELY_FALSE_POSITIVE, name="CSRF"),
        make_result(Verdict.UNDETERMINED, name="Broken Auth"),
    ]

    HtmlReporter(output_path=str(output_file)).render(results)

    assert output_file.exists()
    html_content = output_file.read_text(encoding="utf-8")
    assert "총 4개" in html_content
    assert "SQL Injection" in html_content
    assert "XSS" in html_content
    assert "확정 위험" in html_content
    assert "위험 추정" in html_content
    assert "오탐 추정" in html_content
    assert "판정 불가" in html_content


def test_html_reporter_escapes_html_in_alert_fields(tmp_path):
    output_file = tmp_path / "report.html"
    result = make_result(
        Verdict.REAL_RISK,
        name="<script>alert(1)</script>",
        reasoning="<img src=x onerror=alert(1)>",
    )

    HtmlReporter(output_path=str(output_file)).render([result])

    html_content = output_file.read_text(encoding="utf-8")
    assert "<script>alert(1)</script>" not in html_content
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_content


def test_html_reporter_defaults_output_path_to_report_html():
    reporter = HtmlReporter()
    assert reporter.output_path == "report.html"

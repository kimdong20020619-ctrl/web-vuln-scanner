import html

from webscan.models import AnalyzedAlert, Verdict

_VERDICT_LABEL = {
    Verdict.CONFIRMED: "확정 위험",
    Verdict.REAL_RISK: "위험 추정",
    Verdict.LIKELY_FALSE_POSITIVE: "오탐 추정",
    Verdict.UNDETERMINED: "판정 불가",
}
_VERDICT_BADGE_CLASS = {
    Verdict.CONFIRMED: "badge-confirmed",
    Verdict.REAL_RISK: "badge-real-risk",
    Verdict.LIKELY_FALSE_POSITIVE: "badge-false-positive",
    Verdict.UNDETERMINED: "badge-undetermined",
}


class HtmlReporter:
    def __init__(self, output_path: str = "report.html"):
        self.output_path = output_path

    def render(self, results: list[AnalyzedAlert]) -> None:
        content = self._build_html(results)
        with open(self.output_path, "w", encoding="utf-8") as f:
            f.write(content)
        print(f"HTML 리포트 생성됨: {self.output_path}")

    def _build_html(self, results: list[AnalyzedAlert]) -> str:
        total = len(results)
        counts = {v: 0 for v in Verdict}
        for r in results:
            counts[r.verdict] += 1

        rows = "\n".join(
            f'<tr><td><span class="badge {_VERDICT_BADGE_CLASS[r.verdict]}">{_VERDICT_LABEL[r.verdict]}</span></td>'
            f"<td>{html.escape(r.alert.name)}</td>"
            f"<td>{html.escape(r.alert.risk)}</td>"
            f"<td>{html.escape(r.alert.url)}</td>"
            f"<td>{html.escape(r.reasoning)}</td>"
            f"<td>{html.escape(r.fix_suggestion)}</td></tr>"
            for r in results
        )

        return f"""<!doctype html>
<html lang="ko">
<head>
<meta charset="utf-8">
<title>웹 취약점 스캔 결과 리포트</title>
<style>
body {{ font-family: sans-serif; margin: 2rem; color: #222; }}
table {{ border-collapse: collapse; width: 100%; }}
th, td {{ border: 1px solid #ccc; padding: 0.5rem; text-align: left; }}
th {{ background: #f0f0f0; }}
.badge {{ padding: 0.2rem 0.5rem; border-radius: 4px; color: white; font-size: 0.85rem; }}
.badge-confirmed {{ background: #b71c1c; }}
.badge-real-risk {{ background: #ef6c00; }}
.badge-false-positive {{ background: #757575; }}
.badge-undetermined {{ background: #6a1b9a; }}
</style>
</head>
<body>
<h1>웹 취약점 스캔 결과 리포트</h1>
<p>총 {total}개 경고 — 확정 위험 {counts[Verdict.CONFIRMED]}개, 위험 추정 {counts[Verdict.REAL_RISK]}개,
오탐 추정 {counts[Verdict.LIKELY_FALSE_POSITIVE]}개, 판정 불가 {counts[Verdict.UNDETERMINED]}개</p>

<table>
<tr><th>판정</th><th>취약점명</th><th>위험도</th><th>URL</th><th>판정 근거</th><th>수정 권고</th></tr>
{rows}
</table>
</body>
</html>
"""

import json
import logging

import ollama

from webscan.models import Alert, AnalyzedAlert, Verdict

logger = logging.getLogger(__name__)

_SKIP_LLM_CONFIDENCE = {"High", "Confirmed"}


class Analyzer:
    def __init__(self, model: str):
        self.model = model

    def analyze(self, alerts: list[Alert]) -> list[AnalyzedAlert]:
        return [self._analyze_one(a) for a in alerts]

    def _analyze_one(self, alert: Alert) -> AnalyzedAlert:
        if alert.confidence in _SKIP_LLM_CONFIDENCE:
            return AnalyzedAlert(
                alert=alert,
                verdict=Verdict.CONFIRMED,
                reasoning=f"ZAP 신뢰도 {alert.confidence} — 재판정 생략",
                fix_suggestion=alert.solution,
            )

        prompt = (
            "다음은 웹 취약점 스캐너(OWASP ZAP)가 발견한 경고다. "
            "이 경고가 실제 취약점인지, 아니면 오탐(false positive)으로 보이는지 판단하라.\n\n"
            f"취약점명: {alert.name}\n"
            f"URL: {alert.url}\n"
            f"파라미터: {alert.param}\n"
            f"증거: {alert.evidence}\n"
            f"설명: {alert.description}\n\n"
            "다음 JSON 형식으로만 답하라(다른 텍스트 없이):\n"
            '{"verdict": "REAL_RISK 또는 LIKELY_FALSE_POSITIVE", '
            '"reasoning": "판정 근거 한두 문장", "fix_suggestion": "수정 권고 한두 문장"}'
        )

        content = None  # 파싱/판정 실패 시에도 원본 LLM 응답을 보존해 사후 확인 가능하게 함(설계 스펙 요구사항)
        try:
            response = ollama.chat(model=self.model, messages=[{"role": "user", "content": prompt}])
            content = response["message"]["content"]
            parsed = json.loads(content)

            verdict_str = parsed["verdict"]
            if verdict_str == "REAL_RISK":
                verdict = Verdict.REAL_RISK
            elif verdict_str == "LIKELY_FALSE_POSITIVE":
                verdict = Verdict.LIKELY_FALSE_POSITIVE
            else:
                raise ValueError(f"예상치 못한 verdict 값: {verdict_str}")

            return AnalyzedAlert(
                alert=alert,
                verdict=verdict,
                reasoning=parsed["reasoning"],
                fix_suggestion=parsed["fix_suggestion"],
            )
        except Exception as e:
            logger.warning("alert '%s' 판정 실패: %s", alert.name, e)
            reasoning = f"판정 불가: {e}"
            if content is not None:
                reasoning += f" (LLM 원본 응답: {content})"
            return AnalyzedAlert(
                alert=alert,
                verdict=Verdict.UNDETERMINED,
                reasoning=reasoning,
                fix_suggestion="",
            )

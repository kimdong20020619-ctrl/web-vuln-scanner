# AI 보조 웹 취약점 스캐너 — 설계 스펙

- 작성일: 2026-07-10
- 상태: 설계 확정 (사용자 승인 완료)

## 개요

OWASP ZAP으로 자동 스캔한 웹 취약점 경고(alert)를 로컬 LLM(Ollama)이 재분석해, 신뢰도가 낮은 경고의 오탐 여부를 재판정하고 심각도·수정 방법을 요약해 HTML 리포트로 정리하는 도구. 스캔 대상은 항상 로컬 Docker로 띄운 OWASP Juice Shop(의도적으로 취약하게 만들어진 연습용 웹앱)이며, 실제 서비스를 대상으로 하지 않는다.

## 목표 / 비목표

**목표**
- ZAP으로 Juice Shop을 spider + active scan
- 신뢰도(confidence)가 낮은 경고를 로컬 LLM이 재판정(실제 위험 vs 오탐 추정) + 심각도 + 수정 권고 생성
- 결과를 공유 가능한 정적 HTML 리포트로 출력

**비목표**
- 실제 프로덕션/제3자 웹 서비스에 대한 스캔 (범위 밖, 항상 로컬 Juice Shop만 대상)
- ZAP 외 다른 스캐너(Nuclei 등) 지원 (향후 확장 과제로 보류)
- 다중 스캔 대상/스케줄링 기능 (범위 밖)

## 아키텍처

3단계 파이프라인. 1번 프로젝트(`llm-redteam-framework`)와 달리 ABC 기반의 다중 구현체 스왑 구조는 채택하지 않는다 — 스캐너(ZAP)·분석기(LLM)·리포터(HTML) 모두 현재 교체 계획이 없는 단일 구현체이므로, 인터페이스를 미리 추상화하면 불필요한 복잡도(YAGNI 위반)가 된다.

```
docker-compose.yml          juice-shop + zap 데몬 컨테이너
src/webscan/
  scanner.py                 ZAP API로 spider+active scan 실행, 원본 alert 리스트 반환
  analyzer.py                alert마다 로컬 Ollama에게 재판정 요청, 구조화된 결과 반환
  reporter.py                HTML 리포트 생성
  models.py                  Alert, AnalyzedAlert 데이터클래스
main.py                      세 단계를 순서대로 실행하는 진입점
```

## 데이터 흐름

1. `docker-compose up` — Juice Shop(포트 3000)과 ZAP 데몬(API 포트 8080) 컨테이너 실행
2. `scanner.py` — ZAP API로 `http://juice-shop:3000` spider 크롤링 → active scan 실행 → 완료까지 폴링 → 발견된 alert 전체를 `scan_results.json`으로 저장
3. `analyzer.py` — `scan_results.json`을 읽어 각 alert마다 재판정 → 판정 결과를 덧붙여 `analyzed_results.json`으로 저장
4. `reporter.py` — `analyzed_results.json`을 읽어 `report.html` 생성
5. `main.py` — 1~4를 순서대로 실행. 중간 JSON 파일을 남겨 스캔은 재사용하고 분석·리포트 단계만 재실행하는 것도 가능하게 한다(스캔이 가장 오래 걸리는 단계이므로).

## 판정 로직 (analyzer.py)

ZAP alert의 confidence(0=False Positive, 1=Low, 2=Medium, 3=High, 4=Confirmed)에 따라 처리를 분기한다:

- **High(3) 또는 Confirmed(4)**: LLM 재판정을 생략하고 그대로 "확정 위험"으로 통과. ZAP이 이미 확신하는 경고까지 재검증하는 것은 낭비. (자동 스캔에서 ZAP이 Confirmed를 직접 매기는 경우는 드물지만, 값이 들어오면 High와 동일하게 취급한다.)
- **그 외(Low, Medium, False Positive 포함)**: LLM에게 alert의 증거(요청/응답 스니펫, 공격 파라미터, ZAP 설명)를 제공하고 구조화된 JSON으로 재판정 요청:

```json
{
  "verdict": "REAL_RISK" | "LIKELY_FALSE_POSITIVE",
  "reasoning": "판정 근거 한두 문장",
  "fix_suggestion": "수정 권고 한두 문장"
}
```

JSON 파싱 실패 시 "판정 불가"로 안전하게 처리한다(1번 프로젝트의 `JudgeStatus.UNDETERMINED`와 동일한 개념). 로컬 Ollama 모델을 재사용하며 별도 API 키·과금이 없다(1번 프로젝트의 LLMJudge와 동일한 원칙).

## 에러 처리

- **Docker/ZAP 연결 실패**: `scanner.py` 시작 시 ZAP API 연결을 확인하고, 실패하면 "Docker Compose가 실행 중인지 확인하세요"라는 명확한 안내와 함께 즉시 중단한다. 스캔 자체가 실패하면 이후 단계가 의미 없으므로, 1번 프로젝트의 "부분 실패 시 계속 진행" 패턴과 달리 여기서는 조기 종료가 적절하다.
- **개별 alert의 LLM 판정 실패**(Ollama 호출 예외): 해당 alert만 "판정 불가"로 표시하고 나머지 alert 분석은 계속 진행한다.
- **LLM 응답이 기대한 JSON 형식이 아닐 때**: 파싱 실패 시 "판정 불가"로 안전하게 처리하고, 원본 LLM 응답 텍스트는 detail 필드에 보존해 사후 확인이 가능하게 한다.

## 테스트 전략

- `scanner.py`: 실제 ZAP 대신 ZAP API 클라이언트를 가짜(mock)로 대체해 "정상 스캔 완료"·"연결 실패" 두 경로를 검증한다.
- `analyzer.py`: Ollama를 monkeypatch해 High/Low confidence 분기, 정상 JSON 판정, JSON 파싱 실패 시 안전 처리를 각각 검증한다.
- `reporter.py`: 고정된 alert 샘플로 HTML 렌더링을 검증한다. alert의 evidence 텍스트는 외부(스캔 대상 웹앱) 응답을 그대로 담고 있어 인젝션 위험이 있으므로, 1번 프로젝트의 `HtmlReporter`와 동일하게 `html.escape()` 처리와 이를 검증하는 테스트를 처음부터 포함한다(1번 프로젝트에서는 이 부분이 사후 발견되어 수정됐으나, 이번에는 설계 단계부터 반영).
- 실제 Docker + ZAP + Juice Shop을 띄운 E2E 검증은 구현 마지막 단계에서 1회 수행한다.

## 저장소 / 문서 관리

- 코드: `web-vuln-scanner` 깃허브 저장소 (1번 프로젝트 `llm-redteam-framework`와 별도 저장소)
- 커밋은 사용자가 직접 진행한다 — AI는 스테이징까지만 수행한다(2026-07-10부터 적용되는 방침).

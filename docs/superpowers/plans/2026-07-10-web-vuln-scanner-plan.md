# AI 보조 웹 취약점 스캐너 구현 계획

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Docker로 띄운 OWASP Juice Shop을 OWASP ZAP으로 자동 스캔하고, 신뢰도가 낮은 경고를 로컬 Ollama LLM이 재판정(실제 위험/오탐 추정)해 심각도·수정 권고와 함께 정적 HTML 리포트로 정리하는 CLI 도구를 완성한다.

**Architecture:** `scanner.py`(ZAP API 스캔) → `analyzer.py`(LLM 재판정) → `reporter.py`(HTML 출력) 3단계 파이프라인. 각 단계는 `models.py`의 데이터클래스(`Alert`, `AnalyzedAlert`, `Verdict`)로 데이터를 주고받고, `persistence.py`가 단계 사이 JSON 저장/로드를 담당해 스캔을 재실행하지 않고 분석·리포트만 다시 돌릴 수 있게 한다. 1번 프로젝트(`llm-redteam-framework`)와 달리 ABC 기반 다중 구현체 스왑 구조는 쓰지 않는다(YAGNI).

**Tech Stack:** Python 3.10+, `python-owasp-zap-v2.4`(ZAP 공식 API 클라이언트), `ollama`(PyPI), `pytest`, Docker + Docker Compose(OWASP Juice Shop + ZAP 데몬 컨테이너).

## Global Constraints

- 스캔 대상은 항상 로컬 Docker로 띄운 OWASP Juice Shop이며, 실제 서비스를 대상으로 하지 않는다.
- ZAP 외 다른 스캐너(Nuclei 등)는 이번 범위에 포함하지 않는다.
- `LLMJudge`/`HtmlReporter` 등 1번 프로젝트에서 이미 검증된 패턴(로컬 Ollama 모델 재사용, JSON 파싱 실패 시 안전한 폴백 상태, HTML 이스케이프 처리)을 그대로 재사용한다.
- ZAP alert의 confidence가 `High` 또는 `Confirmed`면 LLM 재판정을 생략한다. 그 외(`Low`/`Medium`/`False Positive`)는 LLM에게 재판정을 요청한다.
- `HtmlReporter`는 설계 단계부터 `html.escape()`를 적용한다(1번 프로젝트에서는 사후 발견되어 수정됐던 문제를 처음부터 반영).
- 커밋은 사용자가 직접 진행한다 — AI는 `git add`로 스테이징까지만 하고 `git commit`을 실행하지 않는다(2026-07-10부터 적용되는 방침).
- 새 의존성 추가는 이 계획에 명시된 것(`python-owasp-zap-v2.4`, `ollama`, `pytest`)으로 한정한다.

---

## 파일 구조

```
web-vuln-scanner/
├── requirements.txt
├── .gitignore
├── docker-compose.yml
├── main.py
├── README.md
├── src/
│   └── webscan/
│       ├── __init__.py
│       ├── models.py         # Alert, AnalyzedAlert, Verdict
│       ├── persistence.py    # save/load 함수
│       ├── scanner.py        # ZapScanner, ScanError
│       ├── analyzer.py       # Analyzer
│       └── reporter.py       # HtmlReporter
├── pytest.ini
└── tests/
    ├── test_models.py
    ├── test_persistence.py
    ├── test_scanner.py
    ├── test_analyzer.py
    └── test_reporter.py
```

---

### Task 1: 프로젝트 스캐폴딩, Docker 환경 확인, docker-compose.yml

**Files:**
- Create: `requirements.txt`
- Create: `.gitignore`
- Create: `pytest.ini`
- Create: `docker-compose.yml`
- Create: `src/webscan/__init__.py` (빈 파일)

**Interfaces:**
- Produces: Python venv + 의존성, Docker Compose로 띄워지는 Juice Shop(3000)·ZAP(8080) 컨테이너

- [ ] **Step 1: Docker 설치 및 실행 확인**

Run: `docker --version && docker compose version`
Expected: 버전 정보 출력(설치 안 되어 있으면 https://www.docker.com/products/docker-desktop 에서 먼저 설치, Docker Desktop 실행 필요)

- [ ] **Step 2: `requirements.txt` 작성**

```
python-owasp-zap-v2.4
ollama
pytest
```

- [ ] **Step 3: 가상환경 생성 및 패키지 설치**

Run: `python -m venv .venv`
Run (Windows git bash): `source .venv/Scripts/activate && pip install -r requirements.txt`
Expected: 세 패키지 모두 `Successfully installed` 출력

- [ ] **Step 4: `.gitignore` 작성**

```
__pycache__/
*.pyc
.venv/
venv/
.env
report.html
scan_results.json
analyzed_results.json
```

- [ ] **Step 5: `docker-compose.yml` 작성**

```yaml
version: "3.8"
services:
  juice-shop:
    image: bkimminich/juice-shop
    ports:
      - "3000:3000"
  zap:
    image: zaproxy/zap-stable
    command: zap.sh -daemon -host 0.0.0.0 -port 8080 -config api.disablekey=true
    ports:
      - "8080:8080"
    depends_on:
      - juice-shop
```

`api.disablekey=true`는 로컬 전용·비공개 환경이라는 전제 하에 API 키 요구사항을 끈다(학습용 도구 범위에서 허용되는 트레이드오프).

- [ ] **Step 6: `pytest.ini` 작성 (src 레이아웃 지원)**

```ini
[pytest]
pythonpath = src
```

- [ ] **Step 7: 디렉터리 구조 생성**

Run: `mkdir -p src/webscan tests`

`src/webscan/__init__.py` 내용: (빈 파일)

- [ ] **Step 8: Docker 이미지 미리 받아두기(선택, 이후 E2E 단계 시간 단축)**

Run: `docker compose pull`
Expected: `juice-shop`, `zap` 두 이미지 다운로드 완료

- [ ] **Step 9: 설치 검증**

Run: `source .venv/Scripts/activate && python -c "import zapv2, ollama, pytest; print('ok')"`
Expected: `ok` 출력

- [ ] **Step 10: 스테이징 (커밋은 사용자가 직접 진행)**

```bash
git add requirements.txt .gitignore pytest.ini docker-compose.yml src/webscan/__init__.py
```

---

### Task 2: 데이터 모델 (`Alert`, `AnalyzedAlert`, `Verdict`)

**Files:**
- Create: `src/webscan/models.py`
- Test: `tests/test_models.py`

**Interfaces:**
- Produces: `Verdict(Enum)` with `CONFIRMED`/`REAL_RISK`/`LIKELY_FALSE_POSITIVE`/`UNDETERMINED`; `Alert(name, risk, confidence, url, param, evidence, description, solution)`; `AnalyzedAlert(alert: Alert, verdict: Verdict, reasoning: str, fix_suggestion: str)`

- [ ] **Step 1: 실패하는 테스트 작성**

`tests/test_models.py`:

```python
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
```

- [ ] **Step 2: 테스트 실행해서 실패 확인**

Run: `source .venv/Scripts/activate && pytest tests/test_models.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'webscan'`

- [ ] **Step 3: 최소 구현 작성**

`src/webscan/models.py`:

```python
from dataclasses import dataclass
from enum import Enum


@dataclass
class Alert:
    name: str
    risk: str
    confidence: str
    url: str
    param: str
    evidence: str
    description: str
    solution: str


class Verdict(Enum):
    CONFIRMED = "confirmed"
    REAL_RISK = "real_risk"
    LIKELY_FALSE_POSITIVE = "likely_false_positive"
    UNDETERMINED = "undetermined"


@dataclass
class AnalyzedAlert:
    alert: Alert
    verdict: Verdict
    reasoning: str
    fix_suggestion: str
```

- [ ] **Step 4: 테스트 실행해서 통과 확인**

Run: `source .venv/Scripts/activate && pytest tests/test_models.py -v`
Expected: `2 passed`

- [ ] **Step 5: 스테이징**

```bash
git add src/webscan/models.py tests/test_models.py
```

---

### Task 3: `persistence.py` (단계 간 JSON 저장/로드)

**Files:**
- Create: `src/webscan/persistence.py`
- Test: `tests/test_persistence.py`

**Interfaces:**
- Consumes: `Alert`, `AnalyzedAlert`, `Verdict` (Task 2)
- Produces: `save_alerts(alerts: list[Alert], path: str) -> None`, `load_alerts(path: str) -> list[Alert]`, `save_analyzed(results: list[AnalyzedAlert], path: str) -> None`, `load_analyzed(path: str) -> list[AnalyzedAlert]`

- [ ] **Step 1: 실패하는 테스트 작성**

`tests/test_persistence.py`:

```python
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
```

- [ ] **Step 2: 테스트 실행해서 실패 확인**

Run: `source .venv/Scripts/activate && pytest tests/test_persistence.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'webscan.persistence'`

- [ ] **Step 3: 최소 구현 작성**

`src/webscan/persistence.py`:

```python
import json
from dataclasses import asdict

from webscan.models import Alert, AnalyzedAlert, Verdict


def save_alerts(alerts: list[Alert], path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump([asdict(a) for a in alerts], f, ensure_ascii=False, indent=2)


def load_alerts(path: str) -> list[Alert]:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    return [Alert(**d) for d in data]


def save_analyzed(results: list[AnalyzedAlert], path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(
            [
                {
                    "alert": asdict(r.alert),
                    "verdict": r.verdict.value,
                    "reasoning": r.reasoning,
                    "fix_suggestion": r.fix_suggestion,
                }
                for r in results
            ],
            f,
            ensure_ascii=False,
            indent=2,
        )


def load_analyzed(path: str) -> list[AnalyzedAlert]:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    return [
        AnalyzedAlert(
            alert=Alert(**d["alert"]),
            verdict=Verdict(d["verdict"]),
            reasoning=d["reasoning"],
            fix_suggestion=d["fix_suggestion"],
        )
        for d in data
    ]
```

- [ ] **Step 4: 테스트 실행해서 통과 확인**

Run: `source .venv/Scripts/activate && pytest tests/test_persistence.py -v`
Expected: `2 passed`

- [ ] **Step 5: 스테이징**

```bash
git add src/webscan/persistence.py tests/test_persistence.py
```

---

### Task 4: `scanner.py` (ZAP API 스캔)

**Files:**
- Create: `src/webscan/scanner.py`
- Test: `tests/test_scanner.py`

**Interfaces:**
- Consumes: `Alert` (Task 2)
- Produces: `ScanError(Exception)`, `ZapScanner(target_url: str, zap_client=None, api_url: str = "http://localhost:8080", api_key: str = "")` with `scan() -> list[Alert]`

`zap_client`를 생성자에서 주입 가능하게 해서(기본값은 실제 `ZAPv2` 클라이언트) 테스트에서 실제 ZAP 없이 가짜 클라이언트로 검증할 수 있게 한다.

- [ ] **Step 1: 실패하는 테스트 작성**

`tests/test_scanner.py`:

```python
import pytest

from webscan.scanner import ScanError, ZapScanner


class FakeSpider:
    def scan(self, url):
        return "1"

    def status(self, scan_id):
        return "100"


class FakeAscan:
    def scan(self, url):
        return "1"

    def status(self, scan_id):
        return "100"


class FakeCore:
    def __init__(self, alerts):
        self._alerts = alerts
        self.version = "2.14.0"

    def alerts(self, baseurl=None):
        return self._alerts


class FakeZapClient:
    def __init__(self, alerts):
        self.core = FakeCore(alerts)
        self.spider = FakeSpider()
        self.ascan = FakeAscan()


class BrokenCore:
    @property
    def version(self):
        raise ConnectionError("연결 거부")


class BrokenZapClient:
    def __init__(self):
        self.core = BrokenCore()


def test_scanner_returns_alerts_after_spider_and_active_scan_complete():
    raw_alerts = [
        {
            "alert": "SQL Injection",
            "risk": "High",
            "confidence": "Medium",
            "url": "http://juice-shop:3000/rest/products/search",
            "param": "q",
            "evidence": "' OR 1=1--",
            "description": "SQL 인젝션 가능",
            "solution": "파라미터화된 쿼리 사용",
        }
    ]
    fake_client = FakeZapClient(raw_alerts)
    scanner = ZapScanner(target_url="http://juice-shop:3000", zap_client=fake_client)

    alerts = scanner.scan()

    assert len(alerts) == 1
    assert alerts[0].name == "SQL Injection"
    assert alerts[0].risk == "High"
    assert alerts[0].confidence == "Medium"
    assert alerts[0].param == "q"


def test_scanner_raises_scan_error_when_zap_unreachable():
    scanner = ZapScanner(target_url="http://juice-shop:3000", zap_client=BrokenZapClient())

    with pytest.raises(ScanError):
        scanner.scan()
```

- [ ] **Step 2: 테스트 실행해서 실패 확인**

Run: `source .venv/Scripts/activate && pytest tests/test_scanner.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'webscan.scanner'`

- [ ] **Step 3: 최소 구현 작성**

`src/webscan/scanner.py`:

```python
import time

from zapv2 import ZAPv2

from webscan.models import Alert


class ScanError(Exception):
    pass


class ZapScanner:
    def __init__(self, target_url: str, zap_client=None, api_url: str = "http://localhost:8080", api_key: str = ""):
        self.target_url = target_url
        self.zap = zap_client or ZAPv2(apikey=api_key, proxies={"http": api_url, "https": api_url})

    def scan(self) -> list[Alert]:
        try:
            self.zap.core.version
        except Exception as e:
            raise ScanError(f"ZAP API에 연결할 수 없습니다. Docker Compose가 실행 중인지 확인하세요: {e}")

        spider_id = self.zap.spider.scan(self.target_url)
        while int(self.zap.spider.status(spider_id)) < 100:
            time.sleep(2)

        ascan_id = self.zap.ascan.scan(self.target_url)
        while int(self.zap.ascan.status(ascan_id)) < 100:
            time.sleep(5)

        raw_alerts = self.zap.core.alerts(baseurl=self.target_url)
        return [
            Alert(
                name=a["alert"],
                risk=a["risk"],
                confidence=a["confidence"],
                url=a["url"],
                param=a.get("param", ""),
                evidence=a.get("evidence", ""),
                description=a.get("description", ""),
                solution=a.get("solution", ""),
            )
            for a in raw_alerts
        ]
```

- [ ] **Step 4: 테스트 실행해서 통과 확인**

Run: `source .venv/Scripts/activate && pytest tests/test_scanner.py -v`
Expected: `2 passed`

- [ ] **Step 5: 스테이징**

```bash
git add src/webscan/scanner.py tests/test_scanner.py
```

---

### Task 5: `analyzer.py` (LLM 재판정)

**Files:**
- Create: `src/webscan/analyzer.py`
- Test: `tests/test_analyzer.py`

**Interfaces:**
- Consumes: `Alert`, `AnalyzedAlert`, `Verdict` (Task 2)
- Produces: `Analyzer(model: str)` with `analyze(alerts: list[Alert]) -> list[AnalyzedAlert]`

- [ ] **Step 1: 실패하는 테스트 작성**

`tests/test_analyzer.py`:

```python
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


def test_unexpected_verdict_value_is_undetermined(monkeypatch):
    def fake_chat(model, messages):
        return {"message": {"content": '{"verdict": "MAYBE", "reasoning": "x", "fix_suggestion": "y"}'}}

    monkeypatch.setattr(analyzer_module.ollama, "chat", fake_chat)

    result = Analyzer(model="llama3").analyze([make_alert(confidence="Medium")])[0]

    assert result.verdict == Verdict.UNDETERMINED
```

- [ ] **Step 2: 테스트 실행해서 실패 확인**

Run: `source .venv/Scripts/activate && pytest tests/test_analyzer.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'webscan.analyzer'`

- [ ] **Step 3: 최소 구현 작성**

`src/webscan/analyzer.py`:

```python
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
            return AnalyzedAlert(
                alert=alert,
                verdict=Verdict.UNDETERMINED,
                reasoning=f"판정 불가: {e}",
                fix_suggestion="",
            )
```

- [ ] **Step 4: 테스트 실행해서 통과 확인**

Run: `source .venv/Scripts/activate && pytest tests/test_analyzer.py -v`
Expected: `6 passed`

- [ ] **Step 5: 스테이징**

```bash
git add src/webscan/analyzer.py tests/test_analyzer.py
```

---

### Task 6: `reporter.py` (HTML 리포트, 이스케이프 처리 포함)

**Files:**
- Create: `src/webscan/reporter.py`
- Test: `tests/test_reporter.py`

**Interfaces:**
- Consumes: `AnalyzedAlert`, `Verdict` (Task 2)
- Produces: `HtmlReporter(output_path: str = "report.html")` with `render(results: list[AnalyzedAlert]) -> None`

- [ ] **Step 1: 실패하는 테스트 작성**

`tests/test_reporter.py`:

```python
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
```

- [ ] **Step 2: 테스트 실행해서 실패 확인**

Run: `source .venv/Scripts/activate && pytest tests/test_reporter.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'webscan.reporter'`

- [ ] **Step 3: 최소 구현 작성**

`src/webscan/reporter.py`:

```python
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
```

- [ ] **Step 4: 테스트 실행해서 통과 확인**

Run: `source .venv/Scripts/activate && pytest tests/test_reporter.py -v`
Expected: `3 passed`

- [ ] **Step 5: 스테이징**

```bash
git add src/webscan/reporter.py tests/test_reporter.py
```

---

### Task 7: `main.py`, README, 전체 검증 + 실제 Docker/ZAP/Ollama E2E

**Files:**
- Create: `main.py`
- Create: `README.md`

**Interfaces:**
- Consumes: `ZapScanner` (Task 4), `Analyzer` (Task 5), `HtmlReporter` (Task 6), `save_alerts`/`load_alerts`/`save_analyzed` (Task 3)

- [ ] **Step 1: CLI 진입점 작성**

`main.py`:

```python
import sys

from webscan.analyzer import Analyzer
from webscan.persistence import load_alerts, save_alerts, save_analyzed
from webscan.reporter import HtmlReporter
from webscan.scanner import ZapScanner

SCAN_RESULTS_PATH = "scan_results.json"
ANALYZED_RESULTS_PATH = "analyzed_results.json"


def main(target_url: str = "http://juice-shop:3000", model: str = "llama3", skip_scan: bool = False) -> None:
    if skip_scan:
        alerts = load_alerts(SCAN_RESULTS_PATH)
    else:
        scanner = ZapScanner(target_url=target_url)
        alerts = scanner.scan()
        save_alerts(alerts, SCAN_RESULTS_PATH)

    analyzer = Analyzer(model=model)
    analyzed = analyzer.analyze(alerts)
    save_analyzed(analyzed, ANALYZED_RESULTS_PATH)

    HtmlReporter().render(analyzed)


if __name__ == "__main__":
    main(skip_scan="--skip-scan" in sys.argv)
```

- [ ] **Step 2: 단위 테스트 스위트 전체 실행**

Run: `source .venv/Scripts/activate && pytest -v`
Expected: 모든 테스트 통과. 예상 개수: models 2 + persistence 2 + scanner 2 + analyzer 6 + reporter 3 = 15개

- [ ] **Step 3: Docker Compose로 Juice Shop + ZAP 실행**

Run: `docker compose up -d`
Expected: 두 컨테이너 모두 `Started`. `docker compose ps`로 두 서비스가 `running` 상태인지 확인.

Run: `curl http://localhost:3000` (또는 브라우저로 접속)
Expected: Juice Shop 페이지 응답 확인

Run: `curl http://localhost:8080` (ZAP API 응답 확인, 몇 초 정도 기동 시간 필요할 수 있음)

- [ ] **Step 4: 실제 스캔·분석·리포트 파이프라인 실행**

Run: `source .venv/Scripts/activate && python main.py`
Expected: spider·active scan 진행(수 분 소요 가능), 완료 후 `report.html` 생성됨. 콘솔에 `HTML 리포트 생성됨: report.html` 출력.

- [ ] **Step 5: 생성된 `report.html` 실제로 열어서 확인**

Run: `source .venv/Scripts/activate && python -c "content = open('report.html', encoding='utf-8').read(); print('길이:', len(content)); print('확정 위험 배지:', content.count('badge-confirmed')); print('위험 추정 배지:', content.count('badge-real-risk')); print('오탐 추정 배지:', content.count('badge-false-positive')); print('판정불가 배지:', content.count('badge-undetermined'))"`
Expected: Juice Shop이 실제로 여러 종류의 취약점을 갖고 있으므로 0개는 아닐 것으로 예상 — 실제 배지 개수를 있는 그대로 기록한다(정확한 개수는 ZAP 스캔 결과에 따라 달라짐, 예단하지 않는다).

- [ ] **Step 6: 스캔 재사용 플래그 검증**

Run: `source .venv/Scripts/activate && python main.py --skip-scan`
Expected: 스캔 단계 없이 기존 `scan_results.json`을 재사용해 분석·리포트만 재실행되고, 훨씬 빠르게 완료됨(수 분이 아니라 수 초~수십 초, LLM 재판정 호출 횟수에 따라 다름)

- [ ] **Step 7: 컨테이너 정리**

Run: `docker compose down`

- [ ] **Step 8: README 작성**

`README.md`:

```markdown
# AI 보조 웹 취약점 스캐너

OWASP ZAP으로 자동 스캔한 웹 취약점 경고를 로컬 Ollama LLM이 재분석해, 신뢰도가 낮은 경고의 오탐 여부를 재판정하고 심각도·수정 방법을 요약해 HTML 리포트로 정리하는 도구입니다. 스캔 대상은 항상 로컬 Docker로 띄운 OWASP Juice Shop(연습용 취약 웹앱)입니다.

## 실행 방법

1. [Docker Desktop](https://www.docker.com/products/docker-desktop) 설치 및 실행
2. [Ollama](https://ollama.com) 설치 후 `ollama pull llama3`
3. `python -m venv .venv && source .venv/Scripts/activate && pip install -r requirements.txt`
4. `docker compose up -d` — Juice Shop(3000)과 ZAP(8080) 컨테이너 실행
5. `python main.py` — 스캔 → LLM 재판정 → `report.html` 생성 (수 분 소요)
6. `report.html`을 브라우저로 열어 결과 확인
7. `python main.py --skip-scan` — 이미 스캔된 결과(`scan_results.json`)로 분석·리포트만 재실행(스캔 재실행 없이 빠르게 확인 가능)
8. 종료 시 `docker compose down`

## 구조

- `ZapScanner`: ZAP API로 Juice Shop을 spider + active scan
- `Analyzer`: ZAP 경고의 신뢰도(confidence)에 따라 로컬 Ollama LLM에게 재판정 요청(High/Confirmed는 생략, Low/Medium/False Positive는 재판정)
- `HtmlReporter`: 판정 결과를 정적 HTML 리포트로 출력(공격자 제어 텍스트는 `html.escape()` 처리)
- `persistence`: 스캔 결과와 분석 결과를 JSON으로 저장/로드해 단계별 재실행 지원

설계 스펙: `docs/superpowers/specs/2026-07-10-web-vuln-scanner-design.md`
```

- [ ] **Step 9: 스테이징**

```bash
git add main.py README.md
```

---

## 완료 기준

- [ ] `pytest -v` 실행 시 15개 테스트 전부 통과
- [ ] `docker compose up -d`로 Juice Shop·ZAP 컨테이너가 정상 기동됨
- [ ] `python main.py` 실행 시 실제 ZAP이 Juice Shop을 스캔하고, 로컬 Ollama가 낮은 신뢰도 경고를 재판정하며, `report.html`이 생성됨
- [ ] `python main.py --skip-scan`으로 스캔 재실행 없이 분석·리포트만 재실행되는 것이 확인됨
- [ ] `report.html`의 alert 텍스트가 이스케이프되어 안전하게 렌더링됨

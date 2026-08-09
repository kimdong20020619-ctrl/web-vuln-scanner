# AI 보조 웹 취약점 스캐너

[![security](https://github.com/kimdong20020619-ctrl/web-vuln-scanner/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/kimdong20020619-ctrl/web-vuln-scanner/actions/workflows/security.yml)

OWASP ZAP으로 자동 스캔한 웹 취약점 경고를 로컬 Ollama LLM이 재분석해, 신뢰도가 낮은 경고의 오탐 여부를 재판정하고 심각도·수정 방법을 요약해 HTML 리포트로 정리하는 도구입니다. 스캔 대상은 항상 로컬 Docker로 띄운 OWASP Juice Shop(연습용 취약 웹앱)입니다.

> **스캐너 자체 감사**: 자체 보안 감사에서 ZAP 데몬이 인증 없이(`api.disablekey=true`) 전 인터페이스에 열려 있는 결함(CWE-306)을 발견해 수정했습니다. 현재는 API 키를 요구하고 포트를 `127.0.0.1`에만 게시합니다 — 키 미설정 시 컨테이너와 스캔이 모두 실패하는 fail-closed 구성입니다. 실행 전 `.env.example`을 `.env`로 복사해 `ZAP_API_KEY`를 채우십시오.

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

## 보안 참고

`docker-compose.yml`의 ZAP은 API 키 없이(`api.disablekey=true`) 모든 주소의 요청을 허용하도록 설정되어 있습니다(로컬호스트 외부에서 오는 API 요청도 permitted 처리). 이는 로컬 학습용 환경에서만 안전하며, 절대 8080 포트를 로컬호스트 밖(공용 네트워크 등)에 노출하지 마세요.

## 알려진 제약 사항

이 머신(RAM 7.8GB)에서는 Docker Desktop + ZAP(active scan) + Ollama를 동시 실행할 때 메모리 부족으로 Docker 엔진이 불안정해지는 현상이 관측되었습니다. 실제 스캔 실행 시 다른 무거운 프로그램을 종료하거나, 더 여유 있는 환경에서 실행하는 것을 권장합니다.

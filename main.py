import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))  # src 레이아웃: 패키지 미설치 상태로 직접 실행 지원

from webscan.analyzer import Analyzer
from webscan.envfile import load_env_file
from webscan.persistence import load_alerts, save_alerts, save_analyzed
from webscan.reporter import HtmlReporter
from webscan.scanner import ZapScanner

ENV_FILE_PATH = Path(__file__).resolve().parent / ".env"  # docker compose 와 같은 .env 를 읽는다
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
    load_env_file(ENV_FILE_PATH)
    main(skip_scan="--skip-scan" in sys.argv)

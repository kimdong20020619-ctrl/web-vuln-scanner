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

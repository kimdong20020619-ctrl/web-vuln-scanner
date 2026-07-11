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


class FlakySpider:
    """spider.status()가 처음 2번은 ConnectionResetError를 던지고 3번째부터 성공하는 이중 스캐너."""

    def __init__(self):
        self.call_count = 0

    def scan(self, url):
        return "1"

    def status(self, scan_id):
        self.call_count += 1
        if self.call_count <= 2:
            raise ConnectionError("일시적인 연결 리셋")
        return "100"


class FlakyZapClient:
    def __init__(self, alerts):
        self.core = FakeCore(alerts)
        self.spider = FlakySpider()
        self.ascan = FakeAscan()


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
    scanner = ZapScanner(
        target_url="http://juice-shop:3000", zap_client=BrokenZapClient(), retries=1, retry_delay=0
    )

    with pytest.raises(ScanError):
        scanner.scan()


def test_scanner_retries_transient_failures_and_eventually_succeeds():
    raw_alerts = [
        {
            "alert": "XSS",
            "risk": "Medium",
            "confidence": "Low",
            "url": "http://juice-shop:3000/search",
            "param": "q",
            "evidence": "<script>",
            "description": "설명",
            "solution": "해결책",
        }
    ]
    fake_client = FlakyZapClient(raw_alerts)
    scanner = ZapScanner(
        target_url="http://juice-shop:3000", zap_client=fake_client, retries=5, retry_delay=0
    )

    alerts = scanner.scan()

    assert len(alerts) == 1
    assert alerts[0].name == "XSS"
    assert fake_client.spider.call_count == 3

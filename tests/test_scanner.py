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

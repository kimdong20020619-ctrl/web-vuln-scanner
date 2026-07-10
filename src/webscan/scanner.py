import time

from zapv2 import ZAPv2

from webscan.models import Alert


class ScanError(Exception):
    pass


class ZapScanner:
    def __init__(self, target_url: str, zap_client=None, api_url: str = "http://127.0.0.1:8080", api_key: str = ""):
        # "localhost"는 이 환경에서 IPv6(::1)로 먼저 해석되어 Docker Desktop의 포트 포워딩과 간헐적으로
        # ConnectionResetError를 일으킴 — 127.0.0.1(IPv4)을 명시해 안정적으로 연결한다.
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

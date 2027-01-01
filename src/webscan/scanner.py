import logging
import os
import time

from zapv2 import ZAPv2

from webscan.models import Alert

logger = logging.getLogger(__name__)


class ScanError(Exception):
    pass


class ZapScanner:
    def __init__(
        self,
        target_url: str,
        zap_client=None,
        api_url: str = "http://127.0.0.1:8080",
        api_key: str | None = None,
        retries: int = 5,
        retry_delay: float = 3.0,
    ):
        # "localhost"는 이 환경에서 IPv6(::1)로 먼저 해석되어 Docker Desktop의 포트 포워딩과 간헐적으로
        # ConnectionResetError를 일으킴 — 127.0.0.1(IPv4)을 명시해 안정적으로 연결한다.
        self.target_url = target_url
        if api_key is None:
            api_key = os.environ.get("ZAP_API_KEY", "")
        # 실제 클라이언트를 쓰는데 키가 없으면 ZAP API가 무인증 상태라는 뜻이므로 진행하지 않는다.
        if zap_client is None and not api_key:
            raise ScanError(
                "ZAP_API_KEY가 설정되지 않았습니다. 프로젝트 폴더의 .env 에 ZAP_API_KEY를 지정하고"
                "(.env.example 참고) docker compose up -d 로 ZAP을 다시 기동한 뒤 python main.py 를 실행하십시오."
            )
        self.zap = zap_client or ZAPv2(apikey=api_key, proxies={"http": api_url, "https": api_url})
        self.retries = retries
        self.retry_delay = retry_delay

    def _call_with_retry(self, fn):
        # Docker Desktop(Windows)의 포트 포워딩이 장시간 폴링 도중 연결을 간헐적으로 리셋하는 것이
        # 실제 스캔에서 관측되어, ZAP API 호출마다 재시도를 둔다(1회 재시도로 부족해 여러 번 재시도).
        last_error = None
        for attempt in range(self.retries):
            try:
                return fn()
            except Exception as e:
                last_error = e
                if attempt < self.retries - 1:
                    logger.warning(
                        "ZAP API 호출 실패(%d/%d회 시도), %.1f초 후 재시도: %s",
                        attempt + 1, self.retries, self.retry_delay, e,
                    )
                    time.sleep(self.retry_delay)
        raise ScanError(f"ZAP API 호출이 {self.retries}회 재시도 후에도 실패했습니다: {last_error}")

    def scan(self) -> list[Alert]:
        self._call_with_retry(lambda: self.zap.core.version)

        spider_id = self._call_with_retry(lambda: self.zap.spider.scan(self.target_url))
        while int(self._call_with_retry(lambda: self.zap.spider.status(spider_id))) < 100:
            time.sleep(2)

        ascan_id = self._call_with_retry(lambda: self.zap.ascan.scan(self.target_url))
        while int(self._call_with_retry(lambda: self.zap.ascan.status(ascan_id))) < 100:
            time.sleep(5)

        raw_alerts = self._call_with_retry(lambda: self.zap.core.alerts(baseurl=self.target_url))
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

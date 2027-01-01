import os
from pathlib import Path


def load_env_file(path: str | Path) -> None:
    """KEY=VALUE 형식의 .env 파일을 읽어 os.environ 에 넣는다.

    docker compose 와 같은 .env 를 python main.py 도 읽게 하려는 목적이다.
    이미 환경 변수로 설정된 값은 덮어쓰지 않는다(셸 값 우선 — compose 와 같은 우선순위).
    파일이 없으면 아무것도 하지 않는다. 새 의존성(python-dotenv)을 늘리지 않으려고 표준 라이브러리로 구현했다.
    """
    env_path = Path(path)
    if not env_path.is_file():
        return

    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if key and key not in os.environ:
            os.environ[key] = value

import os

from webscan.envfile import load_env_file


def test_loads_key_from_env_file(tmp_path, monkeypatch):
    monkeypatch.delenv("ZAP_API_KEY", raising=False)
    env = tmp_path / ".env"
    env.write_text("# 주석\n\nZAP_API_KEY=abc123\n", encoding="utf-8")

    load_env_file(env)

    assert os.environ["ZAP_API_KEY"] == "abc123"


def test_strips_quotes(tmp_path, monkeypatch):
    monkeypatch.delenv("ZAP_API_KEY", raising=False)
    env = tmp_path / ".env"
    env.write_text('ZAP_API_KEY="quoted-key"\n', encoding="utf-8")

    load_env_file(env)

    assert os.environ["ZAP_API_KEY"] == "quoted-key"


def test_does_not_override_existing_env(tmp_path, monkeypatch):
    monkeypatch.setenv("ZAP_API_KEY", "from-shell")
    env = tmp_path / ".env"
    env.write_text("ZAP_API_KEY=from-file\n", encoding="utf-8")

    load_env_file(env)

    assert os.environ["ZAP_API_KEY"] == "from-shell"


def test_missing_file_is_ignored(tmp_path, monkeypatch):
    monkeypatch.delenv("ZAP_API_KEY", raising=False)

    load_env_file(tmp_path / "없는파일.env")

    assert "ZAP_API_KEY" not in os.environ

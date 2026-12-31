from pathlib import Path

import pytest

from the_sentinel.config import (
    get_config_dir,
    get_gemini_env_path,
    load_gemini_credentials,
    parse_env_file,
)


def test_get_config_dir_honors_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    custom_dir: Path = tmp_path / "custom_config"
    monkeypatch.setenv("CONFIG_DIR", str(custom_dir))
    assert get_config_dir() == custom_dir.resolve()


def test_get_config_dir_defaults_without_legacy_fallback(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("CONFIG_DIR", raising=False)
    monkeypatch.setenv("CORE_LIB_CONFIG_DIR", str(tmp_path / "legacy"))
    assert get_config_dir() == Path("~/.config").expanduser().resolve()


def test_get_gemini_env_path_resolution(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    config_dir: Path = tmp_path / "cfg"
    monkeypatch.setenv("CONFIG_DIR", str(config_dir))

    # Default path
    monkeypatch.delenv("GEMINI_ENV_PATH", raising=False)
    assert get_gemini_env_path() == (config_dir / "credentials" / "api.env").resolve()

    # Prefixed relative path
    monkeypatch.setenv("GEMINI_ENV_PATH", "${CONFIG_DIR}/custom/api.env")
    assert get_gemini_env_path() == (config_dir / "custom" / "api.env").resolve()


def test_parse_env_file_parses_cleanly(tmp_path: Path) -> None:
    env_file: Path = tmp_path / "test.env"
    env_file.write_text(
        "# Comment\nGEMINI_API_KEY=\"secret-key\"\nGEMINI_MODEL='gemini-2.5-pro'\n\nEMPTY=\n",
        encoding="utf-8",
    )
    parsed: dict[str, str] = parse_env_file(env_file)
    assert parsed["GEMINI_API_KEY"] == "secret-key"
    assert parsed["GEMINI_MODEL"] == "gemini-2.5-pro"
    assert parsed["EMPTY"] == ""


def test_load_gemini_credentials_success(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    config_dir: Path = tmp_path / "config"
    cred_file: Path = config_dir / "credentials" / "api.env"
    cred_file.parent.mkdir(parents=True, exist_ok=True)
    cred_file.write_text(
        "GEMINI_API_KEY=test-api-key\nGEMINI_MODEL=gemini-2.5-flash\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("CONFIG_DIR", str(config_dir))

    api_key, model = load_gemini_credentials()
    assert api_key == "test-api-key"
    assert model == "gemini-2.5-flash"


def test_load_gemini_credentials_missing_file_raises_runtime_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    config_dir: Path = tmp_path / "non_existent"
    monkeypatch.setenv("CONFIG_DIR", str(config_dir))

    with pytest.raises(RuntimeError, match="Gemini credentials file does not exist"):
        load_gemini_credentials()


@pytest.mark.parametrize(
    "file_content,expected_err",
    [
        ("GEMINI_MODEL=gemini-2.5-flash\n", "GEMINI_API_KEY"),
        ("GEMINI_API_KEY=\nGEMINI_MODEL=gemini-2.5-flash\n", "GEMINI_API_KEY"),
        ("GEMINI_API_KEY=test-key\n", "GEMINI_MODEL"),
        ("GEMINI_API_KEY=test-key\nGEMINI_MODEL=  \n", "GEMINI_MODEL"),
    ],
)
def test_load_gemini_credentials_missing_values_raises_value_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, file_content: str, expected_err: str
) -> None:
    config_dir: Path = tmp_path / "config"
    cred_file: Path = config_dir / "credentials" / "api.env"
    cred_file.parent.mkdir(parents=True, exist_ok=True)
    cred_file.write_text(file_content, encoding="utf-8")
    monkeypatch.setenv("CONFIG_DIR", str(config_dir))

    with pytest.raises(ValueError, match=expected_err):
        load_gemini_credentials()

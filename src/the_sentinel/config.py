"""Configuration directory and portable credential path resolution.

All credentials and environment configurations resolve relative to CONFIG_DIR,
defaulting to ~/.config expanded to the user's home directory.
"""

from __future__ import annotations

import os
from pathlib import Path


def get_config_dir() -> Path:
    """Return the base user configuration directory.

    Resolves the CONFIG_DIR environment variable, defaulting to '~/.config'
    expanded to the user's home directory.
    """
    raw_dir: str = os.getenv("CONFIG_DIR") or "~/.config"
    return Path(raw_dir).expanduser().resolve()


def get_credentials_dir() -> Path:
    """Return the base credentials directory (<CONFIG_DIR>/credentials)."""
    return get_config_dir() / "credentials"


def _resolve_credentials_path(raw_path: str) -> Path:
    """Resolve an explicit credentials path relative to CONFIG_DIR.

    Strips any leading '${CONFIG_DIR}/' or '$CONFIG_DIR/' prefix before resolving.
    """
    cleaned: str = raw_path.strip()
    if cleaned.startswith("${CONFIG_DIR}/"):
        cleaned = cleaned[len("${CONFIG_DIR}/") :]
    elif cleaned.startswith("$CONFIG_DIR/"):
        cleaned = cleaned[len("$CONFIG_DIR/") :]
    path: Path = Path(cleaned).expanduser()
    if not path.is_absolute():
        return (get_config_dir() / path).resolve()
    return path.resolve()


def get_gemini_env_path() -> Path:
    """Return the resolved Gemini API environment credentials file path.

    Honors GEMINI_ENV_PATH environment variable if set. If relative, resolves
    relative to CONFIG_DIR; otherwise defaults to <CONFIG_DIR>/credentials/api.env.
    """
    explicit: str | None = os.getenv("GEMINI_ENV_PATH")
    if explicit and explicit.strip():
        return _resolve_credentials_path(explicit)
    return (get_credentials_dir() / "api.env").resolve()


def parse_env_file(path: Path) -> dict[str, str]:
    """Parse a key-value .env file without external dependencies.

    Ignores comments, strips surrounding whitespace and matching quotes.
    Raises RuntimeError if the file cannot be read due to permissions or OS errors.
    """
    if not path.is_file():
        return {}
    try:
        content: str = path.read_text(encoding="utf-8")
    except (OSError, PermissionError) as exc:
        raise RuntimeError(f"Failed to read credentials file at '{path}': {exc}") from exc

    results: dict[str, str] = {}
    for line in content.splitlines():
        stripped: str = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "=" not in stripped:
            continue
        key, raw_val = stripped.split("=", 1)
        clean_key: str = key.strip()
        clean_val: str = raw_val.strip()
        if (clean_val.startswith('"') and clean_val.endswith('"')) or (
            clean_val.startswith("'") and clean_val.endswith("'")
        ):
            clean_val = clean_val[1:-1]
        results[clean_key] = clean_val
    return results


def load_gemini_credentials() -> tuple[str, str]:
    """Load Gemini API credentials strictly from the resolved api.env file.

    Resolves the credentials file via get_gemini_env_path() (under CONFIG_DIR)
    without falling back to local .env files, process environment variables,
    or hardcoded default model names.

    Returns:
        Tuple of (api_key, model_name).

    Raises:
        RuntimeError: If the resolved Gemini credentials file does not exist.
        ValueError: If GEMINI_API_KEY or GEMINI_MODEL is missing or empty.
    """
    gemini_env_path: Path = get_gemini_env_path()
    if not gemini_env_path.is_file():
        raise RuntimeError(
            f"Gemini credentials file does not exist at resolved path: {gemini_env_path} "
            f"(under CONFIG_DIR: {get_config_dir()})"
        )

    values: dict[str, str] = parse_env_file(gemini_env_path)
    api_key: str = values.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        raise ValueError(
            f"Required credential 'GEMINI_API_KEY' is missing or empty in credentials file "
            f"'{gemini_env_path}' under CONFIG_DIR ('{get_config_dir()}')."
        )

    model_name: str = values.get("GEMINI_MODEL", "").strip()
    if not model_name:
        raise ValueError(
            f"Required credential 'GEMINI_MODEL' is missing or empty in credentials file "
            f"'{gemini_env_path}' under CONFIG_DIR ('{get_config_dir()}')."
        )

    return (api_key, model_name)

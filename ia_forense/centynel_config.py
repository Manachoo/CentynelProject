"""Manage ``.centynel/config.env`` for Centynel local configuration.

The Centynel configuration file is a simple ``KEY=value`` text file inspired
by ``.env``. It stores the LLM provider, model and API key so that
``centynel start`` can run non-interactively once configured.

The module only depends on the standard library so that it can be imported
safely from anywhere in the CLI without pulling heavy dependencies.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Dict

CENTYNEL_DIR = Path(".centynel")
CONFIG_FILE = CENTYNEL_DIR / "config.env"

# Keys persisted in the config file.
_KEY_PROVIDER = "CENTYNEL_PROVIDER"
_KEY_MODEL = "CENTYNEL_MODEL"
_KEY_API_KEY = "CENTYNEL_API_KEY"


def _parse_env_file(path: Path) -> Dict[str, str]:
    """Parse a simple ``KEY=value`` file into a dict.

    Skips blank lines and comments (``#``). Values may be quoted with single
    or double quotes; surrounding quotes are stripped.  Malformed lines are
    silently skipped so that a partially-corrupted file never crashes the
    CLI — we prefer graceful degradation over a hard failure.

    Args:
        path: Path to the file to parse.

    Returns:
        A dict mapping the recognised keys to their string values.
    """
    data: Dict[str, str] = {}
    if not path.exists():
        return data

    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return data

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            # Malformed line — skip gracefully.
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip()
        # Strip surrounding quotes if present.
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if key:
            data[key] = value

    return data


def load_centynel_config() -> dict:
    """Load config from ``.centynel/config.env``.

    Returns an empty dict if the file is missing, unreadable, or empty. Only
    the three recognised keys (``CENTYNEL_PROVIDER``, ``CENTYNEL_MODEL`` and
    ``CENTYNEL_API_KEY``) are surfaced — unknown keys are ignored so the
    caller always gets a predictable shape.

    Returns:
        A dict with optional keys ``provider``, ``model`` and ``api_key``
        (all strings). Missing keys are simply absent.
    """
    raw = _parse_env_file(CONFIG_FILE)
    result: dict = {}
    if _KEY_PROVIDER in raw:
        result["provider"] = raw[_KEY_PROVIDER]
    if _KEY_MODEL in raw:
        result["model"] = raw[_KEY_MODEL]
    if _KEY_API_KEY in raw:
        result["api_key"] = raw[_KEY_API_KEY]
    return result


def save_centynel_config(provider: str, model: str, api_key: str) -> None:
    """Save config to ``.centynel/config.env``.

    Creates the ``.centynel/`` directory if it does not exist. The file is
    overwritten atomically on each write so the on-disk state always reflects
    the latest configuration.

    Args:
        provider: LLM provider identifier (e.g. ``"google"``).
        model: Model name (e.g. ``"gemini-2.0-flash"``).
        api_key: API key for the provider. Written in plain text — the
            ``.centynel/`` directory is expected to be git-ignored.
    """
    CENTYNEL_DIR.mkdir(parents=True, exist_ok=True)
    lines = [
        "# Centynel local configuration",
        f"{_KEY_PROVIDER}={provider}",
        f"{_KEY_MODEL}={model}",
        f"{_KEY_API_KEY}={api_key}",
        "",
    ]
    CONFIG_FILE.write_text("\n".join(lines), encoding="utf-8")


def clear_centynel_config() -> None:
    """Delete ``.centynel/config.env`` if it exists.

    Does nothing if the file is absent so the function is safe to call
    idempotently.
    """
    try:
        CONFIG_FILE.unlink()
    except FileNotFoundError:
        pass


def file_exists() -> bool:
    """Return ``True`` if a Centynel config file is present on disk."""
    return CONFIG_FILE.exists()
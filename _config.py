"""Plugin configuration. Sources, highest precedence first:

1. ``<HERMES_HOME>/plugin-data/glassagent-push/glassagent-push.json`` (or ``GLASSAGENT_PUSH_CONFIG``).
2. The Hermes plugin settings subtree ``plugins.entries.glassagent-push.settings`` (written by the
   gateway's ``plugins.manage`` ``settings`` action; read through ``ctx.get_config``). Non-secret keys:
   ``relay_url``, ``sender_id``, ``glassagent.push.mutes``.
3. Environment variables for the two secrets (declared ``type: secret`` in plugin.yaml, so Hermes
   stores them in ``.env``): ``GLASSAGENT_PUSH_SENDER_SECRET``, ``GLASSAGENT_PUSH_ENCRYPTION_KEY``.

Never logs file contents or values. Any problem => ``load_settings()`` returns None and the plugin stays inert.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, FrozenSet, Optional
from urllib.parse import urlsplit

PLUGIN_NAME = "glassagent-push"
CONFIG_FILENAME = "glassagent-push.json"
MUTES_KEY = "glassagent.push.mutes"
RELAY_KEY = "relay_url"
SENDER_ID_KEY = "sender_id"
SENDER_SECRET_ENV = "GLASSAGENT_PUSH_SENDER_SECRET"
ENCRYPTION_KEY_ENV = "GLASSAGENT_PUSH_ENCRYPTION_KEY"
CONFIG_ENV = "GLASSAGENT_PUSH_CONFIG"  # optional override (tests / unusual layouts)

logger = logging.getLogger("glassagent_push")

# Set by register(ctx): reads ``plugins.entries.glassagent-push.settings.<key>`` from Hermes config.
_settings_getter: Optional[Callable[[str, Any], Any]] = None


def set_settings_source(getter: Optional[Callable[[str, Any], Any]]) -> None:
    global _settings_getter
    _settings_getter = getter


@dataclass(frozen=True)
class Settings:
    relay_url: str
    sender_id: str
    sender_secret: str = field(repr=False)
    key: bytes = field(repr=False)
    mutes: FrozenSet[str] = frozenset()


def hermes_home() -> Path:
    env = os.environ.get("HERMES_HOME", "").strip()
    return Path(env).expanduser() if env else Path.home() / ".hermes"


def profile_name(home: Optional[Path] = None) -> str:
    """Hermes names profile homes ``<root>/profiles/<name>``; the default home is ``default``."""
    home = home or hermes_home()
    if home.parent.name == "profiles" and home.name:
        return home.name
    return "default"


def config_path() -> Path:
    override = os.environ.get(CONFIG_ENV, "").strip()
    if override:
        return Path(override).expanduser()
    return hermes_home() / "plugin-data" / PLUGIN_NAME / CONFIG_FILENAME


def _decode_key(value: object) -> Optional[bytes]:
    if not isinstance(value, str) or not value:
        return None
    try:
        from ._envelope import b64url_decode
        raw = b64url_decode(value.strip())
    except Exception:
        return None
    return raw if len(raw) == 32 else None


def _normalize_relay(value: object) -> Optional[str]:
    """https only; plain http is allowed for loopback hosts (local relay development)."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parts = urlsplit(value.strip())
        host = parts.hostname or ""
    except ValueError:
        return None
    if not host or parts.query or parts.fragment:
        return None
    if parts.scheme == "https":
        pass
    elif parts.scheme == "http":
        try:
            if not ipaddress.ip_address(host).is_loopback:
                return None
        except ValueError:
            if host != "localhost":
                return None
    else:
        return None
    return "%s://%s%s" % (parts.scheme, parts.netloc, parts.path.rstrip("/"))


def _clean_token(value: object) -> Optional[str]:
    if not isinstance(value, str) or not value or any(c.isspace() for c in value):
        return None
    return value


def _read_file_config() -> dict:
    path = config_path()
    if not path.is_file():
        return {}
    if os.name == "posix" and stat.S_IMODE(path.stat().st_mode) & 0o077:
        logger.warning("glassagent-push config is readable by other users; chmod 600 it")
    data = json.loads(path.read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else {}


def _from_settings(key: str) -> Any:
    if _settings_getter is None:
        return None
    try:
        return _settings_getter(key, None)
    except Exception:
        return None


def _dotenv_value(name: str) -> Optional[str]:
    """Read ``name`` from the profile's .env at call time (hook time), not at import time.

    A profile-routed gateway publishes .env writes to its scope mapping rather than ``os.environ``,
    so the file is the source that always reflects the latest PUT /api/env. Guarded: any failure
    falls through to ``os.environ``.
    """
    try:
        from hermes_cli.config import load_env  # imported lazily: the plugin also runs outside Hermes
        value = load_env().get(name)
        return value if isinstance(value, str) else None
    except Exception:
        return None


def _env_value(name: str) -> Optional[str]:
    return _dotenv_value(name) or os.environ.get(name) or None


def _pick(data: dict, key: str, env: Optional[str] = None) -> Any:
    """First non-empty value: JSON file, then Hermes settings, then .env / environment."""
    for value in (data.get(key), _from_settings(key), _env_value(env) if env else None):
        if value is None or value == "" or value == []:
            continue
        return value
    return None


MAX_MUTES = 1000
MAX_MUTE_LEN = 256


def load_settings() -> Optional[Settings]:
    """Return usable settings, or None (unconfigured, unreadable or invalid)."""
    try:
        data = _read_file_config()
        relay = _normalize_relay(_pick(data, RELAY_KEY))
        sender_id = _clean_token(_pick(data, SENDER_ID_KEY))
        secret = _clean_token(_pick(data, "sender_secret", SENDER_SECRET_ENV))
        key = _decode_key(_pick(data, "encryption_key", ENCRYPTION_KEY_ENV))
        if not (relay and sender_id and secret and key) or "." in sender_id:
            return None
        raw_mutes = _pick(data, MUTES_KEY) or []
        if not isinstance(raw_mutes, list):
            raw_mutes = []
        # Bounded: a broken or hostile writer cannot bloat what every turn loads.
        mutes = frozenset(m.strip().lower() for m in raw_mutes[:MAX_MUTES]
                          if isinstance(m, str) and m.strip() and len(m.strip()) <= MAX_MUTE_LEN)
        return Settings(relay_url=relay, sender_id=sender_id, sender_secret=secret,
                        key=key, mutes=mutes)
    except Exception:
        logger.debug("glassagent-push config unusable; plugin inert")
        return None

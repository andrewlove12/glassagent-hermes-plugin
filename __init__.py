"""glassagent-push: encrypted, fire-and-forget push notifications for GlassAgent.

Observer on ``post_llm_call``. Sends one encrypted envelope per final assistant reply to the relay
(docs/push-envelope.md). Inert (no network, no errors) until ``glassagent-push.json`` is configured.
"""

from __future__ import annotations

import logging
import time
from typing import Any, FrozenSet, Optional

from ._config import load_settings, profile_name, set_settings_source
from ._envelope import (
    is_silent_reply,
    make_payload,
    sanitize_preview,
    seal_envelope,
    thread_id,
)
from ._sender import PushSender

logger = logging.getLogger("glassagent_push")

# Module-level sender: the hook only enqueues; the worker thread does the POST.
SENDER = PushSender()

# Any of these truthy in the hook kwargs marks a subagent/child turn.
_SUBAGENT_FLAGS = ("is_subagent", "subagent", "parent_session_id", "parent_subagent_id",
                   "child_subagent_id", "child_session_id")


_CRON_PROMPT_PREFIX = "[IMPORTANT: You are running as a scheduled cron job"


def _skip_reason(kwargs: dict, text: Any) -> Optional[str]:
    if kwargs.get("interrupted") or kwargs.get("completed") is False:
        return "interrupted"
    if kwargs.get("platform") == "subagent" or any(kwargs.get(k) for k in _SUBAGENT_FLAGS):
        return "subagent"
    # Scheduled jobs are not replies to the user; their output is delivered by the job's own target.
    if kwargs.get("platform") == "cron":
        return "cron"
    prompt = kwargs.get("user_message")
    if isinstance(prompt, str) and prompt.lstrip().startswith(_CRON_PROMPT_PREFIX):
        return "cron"
    if not isinstance(text, str) or not text.strip():
        return "empty"
    if is_silent_reply(text):
        return "silent"
    session_id = kwargs.get("session_id")
    if isinstance(session_id, str) and session_id.strip():
        settings = load_settings()
        if settings is not None and is_muted(settings.mutes, session_id, profile_name()):
            return "muted"
    return None


def is_muted(mutes: FrozenSet[str], session_id: str, profile: str) -> bool:
    """Exact match on ``session:<id>`` or ``bot:<profile>`` (keys are stored lowercase by _config).

    Legacy keys (bare session id, thread hash) keep working for existing installs.
    """
    if not mutes:
        return False
    sid = session_id.strip().lower()
    keys = ("session:" + sid, "bot:" + profile.strip().lower(), sid,
            thread_id(profile, session_id))
    return any(key in mutes for key in keys)


def _push(kwargs: dict) -> None:
    text = kwargs.get("assistant_response")
    reason = _skip_reason(kwargs, text)
    if reason:
        logger.debug("glassagent-push skipped: %s", reason)
        return
    settings = load_settings()
    if settings is None:
        return
    session_id = kwargs.get("session_id")
    if not isinstance(session_id, str) or not session_id.strip():
        return
    profile = profile_name()
    thread = thread_id(profile, session_id)
    preview = sanitize_preview(text)
    if not preview:
        return
    title = sanitize_preview(kwargs.get("user_message"))[:60] or "GlassAgent"
    payload = make_payload(session_id, profile, title, preview, int(time.time()))
    envelope = seal_envelope(settings.key, payload, thread)
    SENDER.submit(
        settings.relay_url + "/v1/push",
        settings.sender_id + "." + settings.sender_secret,
        {"thread": thread, "collapse": thread, "envelope": envelope},
    )


def _on_post_llm_call(**kwargs: Any) -> None:
    """Never blocks and never raises into the turn."""
    try:
        _push(kwargs)
    except Exception:
        logger.debug("glassagent-push skipped a turn")


def register(ctx: Any) -> None:
    # Non-secret settings come from plugins.entries.glassagent-push.settings (plugins.manage settings).
    set_settings_source(getattr(ctx, "get_config", None))
    ctx.register_hook("post_llm_call", _on_post_llm_call)

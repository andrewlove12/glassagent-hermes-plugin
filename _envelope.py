"""Envelope v1 (docs/push-envelope.md): preview sanitizing, thread id, seal/open."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from typing import Optional

from . import _crypto

PROTOCOL_VERSION = 1
AAD_PREFIX = "glassagent-push-v1|"
PREVIEW_MAX = 160
ENVELOPE_MAX_BYTES = 2048
SILENT_REPLIES = frozenset({"[SILENT]", "NO_REPLY"})

# ---- preview sanitizing --------------------------------------------------------------------

_MEDIA_LINE = re.compile(r"(?m)^[ \t]*MEDIA:[^\n]*$")
_FENCE_LINE = re.compile(r"(?m)^[ \t]*```[^\n]*$")
_IMAGE = re.compile(r"!\[[^\]]*\]\([^)]*\)")
_LINK = re.compile(r"\[([^\]]*)\]\([^)]*\)")
_URL = re.compile(r"\b(https?)://([^\s<>\"'()\[\]]+)")
_WIN_PATH = re.compile(r"(?:\\\\[^\s]+|\b[A-Za-z]:[\\/][^\s]*)")
_HOME_PATH = re.compile(r"~/[^\s]*")
_POSIX_PATH = re.compile(r"(?<![\w:/.~])/(?:[\w.\-~]+/)+[\w.\-~]*")
_HTML = re.compile(r"<[^>\n]+>")
_HEADER = re.compile(r"(?m)^[ \t]{0,3}#{1,6}[ \t]*")
_QUOTE = re.compile(r"(?m)^[ \t]*>[ \t]?")
_BULLET = re.compile(r"(?m)^[ \t]*(?:[-*+]|\d+[.)])[ \t]+")
_HRULE = re.compile(r"(?m)^[ \t]*(?:-{3,}|\*{3,}|_{3,})[ \t]*$")
_BOLD = re.compile(r"(\*\*|__)(.+?)\1")
_STRIKE = re.compile(r"~~(.+?)~~")
_ITALIC_STAR = re.compile(r"(?<!\w)\*(?!\s)(.+?)(?<!\s)\*(?!\w)")
_ITALIC_UND = re.compile(r"(?<!\w)_(?!\s)(.+?)(?<!\s)_(?!\w)")
_CODE = re.compile(r"`+([^`]*)`+")


def _url_sub(m: "re.Match") -> str:
    # Keep scheme://host/path; drop query string and fragment.
    cut = re.split(r"[?#]", m.group(2), 1)[0]
    return "%s://%s" % (m.group(1), cut)


def sanitize_preview(text: object) -> str:
    """Plain-text preview: markdown stripped, MEDIA lines / paths / URL queries removed, <=160 chars."""
    if not isinstance(text, str):
        return ""
    t = _MEDIA_LINE.sub("", text)
    t = _FENCE_LINE.sub("", t)
    t = _IMAGE.sub("", t)
    t = _LINK.sub(r"\1", t)
    t = _URL.sub(_url_sub, t)
    t = _WIN_PATH.sub("", t)
    t = _HOME_PATH.sub("", t)
    t = _POSIX_PATH.sub("", t)
    t = _HTML.sub("", t)
    t = _HRULE.sub("", t)
    t = _HEADER.sub("", t)
    t = _QUOTE.sub("", t)
    t = _BULLET.sub("", t)
    t = _BOLD.sub(r"\2", t)
    t = _STRIKE.sub(r"\1", t)
    t = _ITALIC_STAR.sub(r"\1", t)
    t = _ITALIC_UND.sub(r"\1", t)
    t = _CODE.sub(r"\1", t)
    t = " ".join(t.split())
    return t[:PREVIEW_MAX].rstrip()


def is_silent_reply(text: object) -> bool:
    if not isinstance(text, str):
        return False
    t = text.strip().strip("`*_ .").upper()
    return t in SILENT_REPLIES or t.startswith("[SILENT]")


# ---- thread / envelope ---------------------------------------------------------------------

def thread_id(profile: str, session_id: str) -> str:
    """lowercase hex of the first 16 bytes of SHA-256(profile + '|' + session_id)."""
    return hashlib.sha256((profile + "|" + session_id).encode("utf-8")).digest()[:16].hex()


def aad_for(thread: str) -> bytes:
    return (AAD_PREFIX + thread).encode("utf-8")


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def make_payload(session_id: str, profile: str, title: str, preview: str, ts: int) -> dict:
    return {
        "v": PROTOCOL_VERSION,
        "session_id": session_id,
        "profile": profile,
        "title": title,
        "preview": preview,
        "ts": int(ts),
    }


def seal_envelope(key: bytes, payload: dict, thread: str, nonce: Optional[bytes] = None) -> str:
    """Encrypt ``payload`` into the v1 envelope string. ``nonce`` is injected by tests ONLY;
    production always draws a random 12-byte nonce."""
    if nonce is None:
        nonce = os.urandom(_crypto.NONCE_LEN)
    plaintext = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    sealed = _crypto.seal(key, nonce, plaintext, aad_for(thread))
    envelope = b64url_encode(nonce + sealed)
    if len(envelope.encode("ascii")) > ENVELOPE_MAX_BYTES:
        raise ValueError("envelope too large")
    return envelope


def open_envelope(key: bytes, envelope: str, thread: str) -> dict:
    """Decrypt an envelope; raises ValueError if the key, thread (AAD) or bytes do not match."""
    raw = b64url_decode(envelope)
    if len(raw) < _crypto.NONCE_LEN + _crypto.TAG_LEN:
        raise ValueError("envelope too short")
    nonce, sealed = raw[:_crypto.NONCE_LEN], raw[_crypto.NONCE_LEN:]
    plaintext = _crypto.open_(key, nonce, sealed, aad_for(thread))
    return json.loads(plaintext.decode("utf-8"))

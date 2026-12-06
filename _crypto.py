"""ChaCha20-Poly1305 AEAD (RFC 8439).

Uses the ``cryptography`` package when it is importable. Otherwise falls back to the pure-Python
implementation here. The fallback is NOT constant-time; it only handles ~300-byte envelopes and is
checked against the RFC 8439 vectors (and against ``cryptography`` when present) by the tests.
"""

from __future__ import annotations

import hmac
import struct

KEY_LEN = 32
NONCE_LEN = 12
TAG_LEN = 16

_M32 = 0xFFFFFFFF
_P1305 = (1 << 130) - 5
_CLAMP = 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF

try:  # pragma: no cover - depends on host
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305 as _CryptoAEAD
except Exception:  # ImportError or a broken install
    _CryptoAEAD = None


def backend_name() -> str:
    return "cryptography" if _CryptoAEAD is not None else "pure-python"


# ---- ChaCha20 (RFC 8439 section 2.3) -------------------------------------------------------

def _rotl(v: int, c: int) -> int:
    return ((v << c) & _M32) | (v >> (32 - c))


def _quarter(s: list, a: int, b: int, c: int, d: int) -> None:
    s[a] = (s[a] + s[b]) & _M32
    s[d] = _rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & _M32
    s[b] = _rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & _M32
    s[d] = _rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & _M32
    s[b] = _rotl(s[b] ^ s[c], 7)


def _block(key_words, counter: int, nonce_words) -> bytes:
    init = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    init += list(key_words) + [counter & _M32] + list(nonce_words)
    w = list(init)
    for _ in range(10):
        _quarter(w, 0, 4, 8, 12)
        _quarter(w, 1, 5, 9, 13)
        _quarter(w, 2, 6, 10, 14)
        _quarter(w, 3, 7, 11, 15)
        _quarter(w, 0, 5, 10, 15)
        _quarter(w, 1, 6, 11, 12)
        _quarter(w, 2, 7, 8, 13)
        _quarter(w, 3, 4, 9, 14)
    return struct.pack("<16I", *[(w[i] + init[i]) & _M32 for i in range(16)])


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    return _block(struct.unpack("<8I", key), counter, struct.unpack("<3I", nonce))


def chacha20_xor(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    kw = struct.unpack("<8I", key)
    nw = struct.unpack("<3I", nonce)
    out = bytearray(len(data))
    for off in range(0, len(data), 64):
        ks = _block(kw, counter + off // 64, nw)
        for i, byte in enumerate(data[off:off + 64]):
            out[off + i] = byte ^ ks[i]
    return bytes(out)


# ---- Poly1305 (RFC 8439 section 2.5) -------------------------------------------------------

def poly1305_mac(msg: bytes, key: bytes) -> bytes:
    r = int.from_bytes(key[:16], "little") & _CLAMP
    s = int.from_bytes(key[16:32], "little")
    acc = 0
    for off in range(0, len(msg), 16):
        blk = msg[off:off + 16]
        n = int.from_bytes(blk, "little") + (1 << (8 * len(blk)))
        acc = ((acc + n) * r) % _P1305
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


# ---- AEAD (RFC 8439 section 2.8) -----------------------------------------------------------

def _pad16(x: bytes) -> bytes:
    return b"\x00" * ((16 - len(x) % 16) % 16)


def _mac_data(aad: bytes, ct: bytes) -> bytes:
    return aad + _pad16(aad) + ct + _pad16(ct) + struct.pack("<QQ", len(aad), len(ct))


def _otk(key: bytes, nonce: bytes) -> bytes:
    return chacha20_xor(key, 0, nonce, b"\x00" * 64)[:32]


def seal_pure(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Pure-Python seal; returns ciphertext || tag."""
    _check(key, nonce)
    ct = chacha20_xor(key, 1, nonce, plaintext)
    return ct + poly1305_mac(_mac_data(aad, ct), _otk(key, nonce))


def open_pure(key: bytes, nonce: bytes, sealed: bytes, aad: bytes = b"") -> bytes:
    """Pure-Python open; raises ValueError on any authentication failure."""
    _check(key, nonce)
    if len(sealed) < TAG_LEN:
        raise ValueError("authentication failed")
    ct, tag = sealed[:-TAG_LEN], sealed[-TAG_LEN:]
    if not hmac.compare_digest(poly1305_mac(_mac_data(aad, ct), _otk(key, nonce)), tag):
        raise ValueError("authentication failed")
    return chacha20_xor(key, 1, nonce, ct)


def _check(key: bytes, nonce: bytes) -> None:
    if len(key) != KEY_LEN:
        raise ValueError("key must be 32 bytes")
    if len(nonce) != NONCE_LEN:
        raise ValueError("nonce must be 12 bytes")


def seal(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """ChaCha20-Poly1305 seal (uses ``cryptography`` when available); returns ciphertext || tag."""
    _check(key, nonce)
    if _CryptoAEAD is not None:
        return _CryptoAEAD(key).encrypt(nonce, plaintext, aad)
    return seal_pure(key, nonce, plaintext, aad)


def open_(key: bytes, nonce: bytes, sealed: bytes, aad: bytes = b"") -> bytes:
    """ChaCha20-Poly1305 open; raises ValueError on authentication failure."""
    _check(key, nonce)
    if _CryptoAEAD is not None:
        try:
            return _CryptoAEAD(key).decrypt(nonce, sealed, aad)
        except Exception:
            raise ValueError("authentication failed") from None
    return open_pure(key, nonce, sealed, aad)

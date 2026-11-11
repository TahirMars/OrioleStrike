"""Session canary helpers (HMAC, dual-role token)."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass

# Platform-minted IDs only (secrets.token_urlsafe). Never accept attacker-controlled IDs.
_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")


@dataclass(frozen=True)
class SessionTokens:
    session_id: str
    canary: str
    nonce: str


def new_session_id() -> str:
    return secrets.token_urlsafe(16)


def is_platform_session_id(session_id: str) -> bool:
    return bool(session_id and _SESSION_ID_RE.fullmatch(session_id))


def mint_canary(secret: str, session_id: str, ingress: str = "web") -> SessionTokens:
    nonce = secrets.token_hex(8)
    msg = f"{session_id}|{ingress}|{nonce}".encode()
    digest = hmac.new(secret.encode(), msg, hashlib.sha256).hexdigest()
    return SessionTokens(session_id=session_id, canary=digest, nonce=nonce)


def verify_canary(
    secret: str,
    session_id: str,
    canary: str,
    nonce: str,
    ingress: str = "web",
) -> bool:
    expected = mint_canary_with_nonce(secret, session_id, nonce, ingress)
    return hmac.compare_digest(expected, canary)


def mint_canary_with_nonce(
    secret: str, session_id: str, nonce: str, ingress: str = "web"
) -> str:
    msg = f"{session_id}|{ingress}|{nonce}".encode()
    return hmac.new(secret.encode(), msg, hashlib.sha256).hexdigest()

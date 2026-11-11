"""Management-plane authentication: admin sessions + edge service token."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import time
from dataclasses import dataclass
from threading import Lock
from typing import Any

from oriole_core.persist import get_db
from oriole_core.settings import get_settings
from oriole_core.store import utc_now

PUBLIC_EXACT = frozenset(
    {
        "/health",
        "/v1/auth/login",
        "/v1/auth/status",
        "/docs",
        "/openapi.json",
        "/redoc",
        "/console",
        "/console/",
        "/console/login.html",
        "/console/login",
        "/",
    }
)

# (method, path_regex) allowed for edge service token
_SERVICE_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("POST", re.compile(r"^/v1/sessions$")),
    ("GET", re.compile(r"^/v1/sessions/[^/]+$")),
    ("GET", re.compile(r"^/v1/sessions/[^/]+/timeline$")),
    ("POST", re.compile(r"^/v1/events$")),
    ("POST", re.compile(r"^/v1/enroll(/.*)?$")),
    # Edge MCP must see / extend armed L4 leases to broadcast callback induction.
    ("GET", re.compile(r"^/v1/counter/tasks$")),
    ("POST", re.compile(r"^/v1/counter/ensure$")),
    ("POST", re.compile(r"^/v1/counter/callback$")),
    ("POST", re.compile(r"^/v1/persona/chat$")),
    ("GET", re.compile(r"^/v1/persona/status$")),
    ("POST", re.compile(r"^/v1/nodes/(register|heartbeat)$")),
    ("GET", re.compile(r"^/v1/config/pull$")),
    ("GET", re.compile(r"^/v1/plugins/catalog$")),
]


@dataclass
class AdminSession:
    token: str
    username: str
    created_at: float
    expires_at: float


class AuthService:
    def __init__(self) -> None:
        self._lock = Lock()
        self._sessions: dict[str, AdminSession] = {}
        self.reload()

    def reload(self) -> None:
        now = time.time()
        self._sessions = {}
        for row in get_db().load_admin_sessions():
            if float(row["expires_at"]) < now:
                get_db().delete_admin_session(row["token"])
                continue
            self._sessions[row["token"]] = AdminSession(
                token=row["token"],
                username=row["username"],
                created_at=float(row["created_at"]),
                expires_at=float(row["expires_at"]),
            )

    def enabled(self) -> bool:
        return get_settings().feature_on("oriole_auth")

    def status(self) -> dict[str, Any]:
        settings = get_settings()
        return {
            "auth_enabled": self.enabled(),
            "admin_user_configured": bool(settings.oriole_admin_user),
            "service_token_configured": bool(settings.oriole_service_token),
            "login_required": self.enabled(),
            "store": get_db().backend,
        }

    def verify_password(self, username: str, password: str) -> bool:
        settings = get_settings()
        if not username or not password:
            return False
        if not hmac.compare_digest(username, settings.oriole_admin_user):
            return False
        expected = settings.oriole_admin_password
        if expected.startswith("sha256:"):
            digest = hashlib.sha256(password.encode("utf-8")).hexdigest()
            return hmac.compare_digest(f"sha256:{digest}", expected)
        return hmac.compare_digest(password, expected)

    def login(self, username: str, password: str) -> dict[str, Any] | None:
        if not self.verify_password(username, password):
            return None
        settings = get_settings()
        token = secrets.token_urlsafe(32)
        now = time.time()
        sess = AdminSession(
            token=token,
            username=username,
            created_at=now,
            expires_at=now + settings.oriole_admin_token_ttl_seconds,
        )
        with self._lock:
            self._sessions[token] = sess
            self._purge_locked(now)
        get_db().upsert_admin_session(token, username, sess.created_at, sess.expires_at)
        return {
            "access_token": token,
            "token_type": "bearer",
            "expires_in": settings.oriole_admin_token_ttl_seconds,
            "username": username,
            "ts": utc_now(),
        }

    def logout(self, token: str) -> None:
        with self._lock:
            self._sessions.pop(token, None)
        get_db().delete_admin_session(token)

    def admin_from_token(self, token: str | None) -> AdminSession | None:
        if not token:
            return None
        now = time.time()
        with self._lock:
            self._purge_locked(now)
            sess = self._sessions.get(token)
            if not sess:
                return None
            if sess.expires_at < now:
                self._sessions.pop(token, None)
                get_db().delete_admin_session(token)
                return None
            return sess

    def service_token_ok(self, token: str | None) -> bool:
        expected = get_settings().oriole_service_token
        if not expected or not token:
            return False
        return hmac.compare_digest(token, expected)

    def authorize(self, path: str, method: str, admin_token: str | None, service_token: str | None) -> str:
        if not self.enabled():
            return "auth_off"
        if path in PUBLIC_EXACT or path.startswith("/console/assets"):
            return "public"

        admin = self.admin_from_token(admin_token)
        if admin:
            return f"admin:{admin.username}"

        if self.service_token_ok(service_token) and self._service_allowed(path, method):
            return "service"

        raise PermissionError("unauthorized")

    def _service_allowed(self, path: str, method: str) -> bool:
        for m, rx in _SERVICE_RULES:
            if method == m and rx.match(path):
                return True
        return False

    def _purge_locked(self, now: float) -> None:
        dead = [k for k, v in self._sessions.items() if v.expires_at < now]
        for k in dead:
            self._sessions.pop(k, None)
            get_db().delete_admin_session(k)


_auth: AuthService | None = None


def get_auth() -> AuthService:
    global _auth
    if _auth is None:
        _auth = AuthService()
    return _auth


def reset_auth() -> None:
    global _auth
    _auth = None


def extract_bearer(authorization: str | None) -> str | None:
    if not authorization:
        return None
    parts = authorization.split(" ", 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1].strip() or None
    return None

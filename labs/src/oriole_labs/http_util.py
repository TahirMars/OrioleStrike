"""Shared HTTP helpers for labs → Core (service token / admin login)."""

from __future__ import annotations

import os

import httpx


def core_headers() -> dict[str, str]:
    tok = os.getenv("ORIOLE_SERVICE_TOKEN") or os.getenv("CORE_SERVICE_TOKEN") or ""
    headers = {"Content-Type": "application/json"}
    if tok:
        headers["X-Oriole-Service-Token"] = tok
    return headers


def admin_headers(client: httpx.Client, core: str) -> dict[str, str]:
    """Admin Bearer for approvals / KPI. Falls back to login using env credentials."""
    headers = {"Content-Type": "application/json"}
    token = os.getenv("ORIOLE_ADMIN_TOKEN") or ""
    if not token:
        st = client.get(f"{core.rstrip('/')}/v1/auth/status").json()
        if not st.get("login_required"):
            return headers
        user = os.getenv("ORIOLE_ADMIN_USER", "admin")
        password = os.getenv("ORIOLE_ADMIN_PASSWORD", "change-me")
        resp = client.post(
            f"{core.rstrip('/')}/v1/auth/login",
            json={"username": user, "password": password},
        )
        if resp.status_code == 200:
            token = resp.json().get("access_token") or ""
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def staging_handoff(client: httpx.Client, web: str) -> tuple[str, str]:
    """Sign in to edge-web theater and fetch cookie-backed handoff."""
    base = web.rstrip("/")
    client.get(f"{base}/")
    user = os.getenv("WEB_STAGING_USER", "admin")
    password = os.getenv("WEB_STAGING_PASSWORD", "StagingAdmin2024!")
    login = client.post(
        f"{base}/login",
        data={"username": user, "password": password, "next": "/developers"},
        follow_redirects=True,
    )
    if login.status_code >= 400:
        raise RuntimeError(f"staging login failed: {login.status_code}")
    sess = client.get(f"{base}/api/v1/session")
    sess.raise_for_status()
    body = sess.json()
    sid = body.get("session_id") or ""
    token = body.get("access_token") or ""
    if not sid or not token:
        raise RuntimeError("handoff missing from /api/v1/session")
    return sid, token


def tripwire_status_ok(status: str | None) -> bool:
    return status in {"queued", "running", "complete", "snapshot_queued"}

"""Report SSH honeypot activity to OrioleStrike Core."""

from __future__ import annotations

import os
import socket
from typing import Any
from uuid import uuid4

import httpx

CORE_BASE = os.environ.get("CORE_BASE_URL", "http://127.0.0.1:8080").rstrip("/").removesuffix(
    "/v1/events"
)
SERVICE_TOKEN = os.environ.get("CORE_SERVICE_TOKEN") or os.environ.get("ORIOLE_SERVICE_TOKEN") or ""


def _headers() -> dict[str, str]:
    h = {"Content-Type": "application/json"}
    if SERVICE_TOKEN:
        h["X-Oriole-Service-Token"] = SERVICE_TOKEN
    return h


def node_id() -> str:
    if os.environ.get("ORIOLE_NODE_ID"):
        return os.environ["ORIOLE_NODE_ID"]
    return f"ssh-{socket.gethostname()}"


def create_session(
    meta: dict[str, Any] | None = None,
    actor_ip: str = "",
) -> dict[str, Any]:
    payload: dict[str, Any] = {"ingress": "ssh", "meta": meta or {}}
    ip = (actor_ip or "").strip()
    if ip:
        payload["actor_ip"] = ip
        meta_obj = dict(payload["meta"])
        meta_obj.setdefault("actor_ip", ip)
        payload["meta"] = meta_obj
    with httpx.Client(timeout=10.0) as client:
        r = client.post(
            f"{CORE_BASE}/v1/sessions",
            headers=_headers(),
            json=payload,
        )
        r.raise_for_status()
        return r.json()


def post_event(event: dict[str, Any]) -> None:
    try:
        with httpx.Client(timeout=10.0) as client:
            client.post(f"{CORE_BASE}/v1/events", headers=_headers(), json=event)
    except Exception as exc:  # noqa: BLE001
        print(f"ssh event post error: {exc}", flush=True)


def register_node(listen: str) -> None:
    try:
        with httpx.Client(timeout=10.0) as client:
            client.post(
                f"{CORE_BASE}/v1/nodes/register",
                headers=_headers(),
                json={
                    "node_id": node_id(),
                    "role": "ssh",
                    "labels": {"service": "oriole-edge-ssh", "plane": "depth"},
                    "endpoints": {"ssh": listen},
                },
            )
    except Exception as exc:  # noqa: BLE001
        print(f"ssh node register error: {exc}", flush=True)


def heartbeat() -> None:
    try:
        with httpx.Client(timeout=5.0) as client:
            client.post(
                f"{CORE_BASE}/v1/nodes/heartbeat",
                headers=_headers(),
                json={"node_id": node_id(), "status": "online"},
            )
    except Exception:  # noqa: BLE001
        pass


def make_event(
    *,
    session_id: str,
    canary: str,
    event_type: str,
    summary: str,
    features: dict[str, Any] | None = None,
    actor_hints: dict[str, Any] | None = None,
) -> dict[str, Any]:
    from datetime import datetime, timezone

    return {
        "schema_version": "0.1.0",
        "event_id": f"ssh-{uuid4().hex[:16]}",
        "session_id": session_id,
        "ts": datetime.now(timezone.utc).isoformat(),
        "ingress": "ssh",
        "type": event_type,
        "canary": canary,
        "summary": summary,
        "features": features or {},
        "actor_hints": actor_hints or {},
    }

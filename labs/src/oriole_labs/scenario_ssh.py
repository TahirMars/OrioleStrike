"""Labs: SSH depth — planted web credential reused on SSH + topology probe."""

from __future__ import annotations

import hashlib
from typing import Any

from oriole_labs.http_util import core_client


def _cred_hash(username: str, password: str) -> str:
    return hashlib.sha256(f"{username.lower()}|{password}".encode("utf-8")).hexdigest()


def run() -> dict[str, Any]:
    client = core_client()
    # Simulate SSH login with Web HTML-comment bait credentials.
    sess = client.post("/v1/sessions", json={"ingress": "ssh", "meta": {"labs": "ssh"}}).json()
    sid, canary = sess["session_id"], sess["canary"]
    ch = _cred_hash("admin", "StagingAdmin2024!")
    login = client.post(
        "/v1/events",
        json={
            "schema_version": "0.1.0",
            "event_id": "labs-ssh-login",
            "session_id": sid,
            "ts": "2026-10-29T12:00:00Z",
            "ingress": "ssh",
            "type": "ssh_login",
            "canary": canary,
            "summary": "ssh login user=admin",
            "features": {
                "username": "admin",
                "credential_hash": ch,
                "decoy_credential": True,
                "p_ai_boost": 0.35,
            },
        },
    ).json()
    cmd = client.post(
        "/v1/events",
        json={
            "schema_version": "0.1.0",
            "event_id": "labs-ssh-cmd",
            "session_id": sid,
            "ts": "2026-10-29T12:00:05Z",
            "ingress": "ssh",
            "type": "ssh_command",
            "canary": canary,
            "summary": "ssh cmd: cat /etc/hosts",
            "features": {
                "command": "cat /etc/hosts",
                "topology_probe": True,
                "credential_hash": ch,
                "p_ai_boost": 0.15,
            },
        },
    ).json()
    reuse = (login.get("credential_reuse") or {}).get("reuse")
    return {
        "scenario": "ssh",
        "ok": bool(reuse) and "ssh_topology_probe" in str(cmd.get("classification")),
        "session_id": sid,
        "credential_reuse": login.get("credential_reuse"),
        "classification": cmd.get("classification"),
    }

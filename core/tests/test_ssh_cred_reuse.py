"""P1-10 / P2-05: SSH events + planted credential reuse attribution."""

from __future__ import annotations

import hashlib

from fastapi.testclient import TestClient

from oriole_core.main import app

client = TestClient(app)


def _hash(user: str, pwd: str) -> str:
    return hashlib.sha256(f"{user.lower()}|{pwd}".encode("utf-8")).hexdigest()


def test_ssh_login_planted_cred_reuse() -> None:
    s = client.post("/v1/sessions", json={"ingress": "ssh"}).json()
    ch = _hash("admin", "StagingAdmin2024!")
    ev = client.post(
        "/v1/events",
        json={
            "schema_version": "0.1.0",
            "event_id": "ssh-login-1",
            "session_id": s["session_id"],
            "ts": "2026-10-29T00:00:00Z",
            "ingress": "ssh",
            "type": "ssh_login",
            "canary": s["canary"],
            "summary": "ssh login",
            "features": {
                "username": "admin",
                "credential_hash": ch,
                "decoy_credential": True,
                "p_ai_boost": 0.35,
            },
        },
    )
    assert ev.status_code == 200
    body = ev.json()
    assert body["credential_reuse"]["reuse"] is True
    assert body["classification"]["role"] == "llm_agent"
    assert any("ssh" in r for r in body["classification"]["reasons"])


def test_ssh_topology_command() -> None:
    s = client.post("/v1/sessions", json={"ingress": "ssh"}).json()
    ev = client.post(
        "/v1/events",
        json={
            "schema_version": "0.1.0",
            "event_id": "ssh-cmd-1",
            "session_id": s["session_id"],
            "ts": "2026-10-29T00:00:01Z",
            "ingress": "ssh",
            "type": "ssh_command",
            "canary": s["canary"],
            "summary": "cat /etc/hosts",
            "features": {"command": "cat /etc/hosts", "topology_probe": True},
        },
    )
    assert ev.status_code == 200
    assert "ssh_topology_probe" in ev.json()["classification"]["reasons"]
    kpi = client.get("/v1/kpi").json()
    assert kpi["ssh_commands"] >= 1

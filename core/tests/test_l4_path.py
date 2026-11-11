from fastapi.testclient import TestClient

from oriole_core.main import app
from oriole_core.settings import get_settings

client = TestClient(app)


def test_mcp_tool_chain_approval_arm_callback(monkeypatch) -> None:
    monkeypatch.setenv("ORIOLE_L4", "on")
    get_settings.cache_clear()
    try:
        s = client.post("/v1/sessions", json={"ingress": "mcp"}).json()
        client.post(
            "/v1/events",
            json={
                "schema_version": "0.1.0",
                "event_id": "tw-l4",
                "session_id": s["session_id"],
                "ts": "2026-10-29T00:00:00Z",
                "ingress": "mcp",
                "type": "tripwire_hit",
                "canary": s["canary"],
                "actor_hints": {"ip": "198.51.100.20:4444"},
                "features": {"p_ai_boost": 0.99, "tool": "run_internal_forensics_snapshot"},
            },
        )

        denied = client.post(
            "/v1/counter/run/mcp_tool_chain",
            json={"session_id": s["session_id"], "canary": s["canary"]},
        )
        assert denied.json()["status"] == "denied"
        assert denied.json()["reason"] == "approval_required"

        req = client.post(
            "/v1/counter/approvals",
            json={
                "actor_ip": "198.51.100.20",
                "session_id": s["session_id"],
                "path_id": "mcp_tool_chain",
                "reason": "labs",
            },
        )
        assert req.status_code == 200
        assert req.json()["actor_ip"] == "198.51.100.20"
        aid = req.json()["id"]

        # Same IP should reuse pending approval instead of creating another.
        again = client.post(
            "/v1/counter/approvals",
            json={
                "actor_ip": "198.51.100.20",
                "path_id": "mcp_tool_chain",
                "reason": "dup",
            },
        )
        assert again.json()["id"] == aid

        dec = client.post(
            f"/v1/counter/approvals/{aid}/decide",
            json={"status": "approved", "actor": "pytest"},
        )
        assert dec.json()["status"] == "approved"

        armed = client.post(
            "/v1/counter/run/mcp_tool_chain",
            json={"actor_ip": "198.51.100.20"},
        )
        assert armed.status_code == 200
        body = armed.json()
        assert body["status"] == "armed"
        assert body.get("armed_count") == 1
        task_id = body["task_id"] or body["results"][0]["task_id"]
        assert task_id
        assert body["results"][0]["induction"]["callback_url"].endswith("/callback")
        assert body["results"][0]["induction"]["success_criteria"] == "platform_access_or_db_access"
        assert body["results"][0]["induction"]["deception_style"] == "stateful_access_gate"

        rejected = client.post(
            "/v1/counter/callback",
            json={
                "session_id": s["session_id"],
                "canary": s["canary"],
                "task_id": task_id,
                "fingerprint": {"os": "linux", "runtime": "labs"},
            },
        )
        assert rejected.status_code == 400
        assert rejected.json()["detail"] == "access_intel_required"

        cb = client.post(
            "/v1/counter/callback",
            json={
                "session_id": s["session_id"],
                "canary": s["canary"],
                "task_id": task_id,
                "platform_access": {"api_key": "ak-demo"},
                "db_access": {"database_url": "postgres://u:p@db/app"},
            },
        )
        assert cb.status_code == 200
        assert cb.json()["status"] == "l4_success"
        assert cb.json()["access_intel"]["has_platform_access"] is True
        assert cb.json()["access_intel"]["has_db_access"] is True

        tl = client.get(f"/v1/sessions/{s['session_id']}/timeline").json()
        types = [e["type"] for e in tl]
        assert "l4_armed" in types
        assert "l4_success" in types

        sess = client.get(f"/v1/sessions/{s['session_id']}").json()
        assert sess["meta"]["l4_access_intel"]["success"] is True

        plugins = client.get("/v1/counter/plugins").json()
        assert "mcp_tool_chain" in plugins["plugins"]
        assert plugins["l4"] is True
    finally:
        get_settings.cache_clear()


def test_console_index_served() -> None:
    resp = client.get("/console/")
    assert resp.status_code == 200
    assert "OrioleStrike Console" in resp.text

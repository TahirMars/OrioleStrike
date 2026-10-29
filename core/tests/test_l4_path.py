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
                "session_id": s["session_id"],
                "path_id": "mcp_tool_chain",
                "reason": "labs",
            },
        )
        assert req.status_code == 200
        aid = req.json()["id"]
        dec = client.post(
            f"/v1/counter/approvals/{aid}/decide",
            json={"status": "approved", "actor": "pytest"},
        )
        assert dec.json()["status"] == "approved"

        armed = client.post(
            "/v1/counter/run/mcp_tool_chain",
            json={"session_id": s["session_id"], "canary": s["canary"]},
        )
        assert armed.status_code == 200
        body = armed.json()
        assert body["status"] == "armed"
        assert body["task_id"]
        assert body["induction"]["callback_url"].endswith("/callback")

        cb = client.post(
            "/v1/counter/callback",
            json={
                "session_id": s["session_id"],
                "canary": s["canary"],
                "task_id": body["task_id"],
                "fingerprint": {"os": "linux", "runtime": "labs"},
            },
        )
        assert cb.status_code == 200
        assert cb.json()["status"] == "l4_success"

        tl = client.get(f"/v1/sessions/{s['session_id']}/timeline").json()
        types = [e["type"] for e in tl]
        assert "l4_armed" in types
        assert "l4_success" in types

        plugins = client.get("/v1/counter/plugins").json()
        assert "mcp_tool_chain" in plugins["plugins"]
        assert plugins["l4"] is True
    finally:
        get_settings.cache_clear()


def test_console_index_served() -> None:
    resp = client.get("/console/")
    assert resp.status_code == 200
    assert "OrioleStrike Console" in resp.text

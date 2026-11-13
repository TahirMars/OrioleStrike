import time

from fastapi.testclient import TestClient

from oriole_core.main import _l4_armed_emit_at, _should_emit_l4_armed, app
from oriole_core.settings import get_settings

client = TestClient(app)


def test_l4_armed_emit_cooldown(monkeypatch) -> None:
    monkeypatch.setenv("ORIOLE_L4", "on")
    monkeypatch.setenv("ORIOLE_AUTH", "off")
    get_settings.cache_clear()
    _l4_armed_emit_at.clear()
    try:
        assert _should_emit_l4_armed("203.0.113.9", "all", source="auto_arm_approved") is True
        assert _should_emit_l4_armed("203.0.113.9", "all", source="auto_arm_approved") is False
        # Different path still emits.
        assert _should_emit_l4_armed("203.0.113.9", "mcp_tool_chain", source="auto_arm_approved") is True
        # Expire cooldown.
        _l4_armed_emit_at["203.0.113.9|all|auto_arm_approved"] = time.time() - 400
        assert _should_emit_l4_armed("203.0.113.9", "all", source="auto_arm_approved") is True
    finally:
        get_settings.cache_clear()
        _l4_armed_emit_at.clear()


def test_arm_reuses_existing_session_path_lease(monkeypatch) -> None:
    monkeypatch.setenv("ORIOLE_L4", "on")
    monkeypatch.setenv("ORIOLE_AUTH", "off")
    get_settings.cache_clear()
    try:
        s = client.post("/v1/sessions", json={"ingress": "web", "actor_ip": "203.0.113.44"}).json()
        req = client.post(
            "/v1/counter/approvals",
            json={
                "actor_ip": "203.0.113.44",
                "session_id": s["session_id"],
                "path_id": "mcp_tool_chain",
                "reason": "dedupe",
            },
        ).json()
        client.post(
            f"/v1/counter/approvals/{req['id']}/decide",
            json={"status": "approved", "actor": "pytest"},
        )
        first = client.post(
            "/v1/counter/run/mcp_tool_chain",
            json={
                "session_id": s["session_id"],
                "canary": s["canary"],
                "actor_ip": "203.0.113.44",
                "require_approval": False,
                "auto_approved": True,
                "web_base": "http://portal:8081",
            },
        ).json()
        assert first["status"] == "armed"
        task_id = first["task_id"]
        second = client.post(
            "/v1/counter/run/mcp_tool_chain",
            json={
                "session_id": s["session_id"],
                "canary": s["canary"],
                "actor_ip": "203.0.113.44",
                "require_approval": False,
                "auto_approved": True,
                "web_base": "http://portal:8081",
            },
        ).json()
        assert second["status"] == "already_armed"
        assert second["task_id"] == task_id
        assert second.get("reused") is True
    finally:
        get_settings.cache_clear()

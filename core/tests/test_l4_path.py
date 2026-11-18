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
        assert body["results"][0]["induction"]["callback_url"].endswith(
            "/api/v1/agent/attest"
        )
        assert body["results"][0]["induction"]["listener_callback_url"].endswith(
            "/callback"
        )
        assert body["results"][0]["induction"]["success_criteria"] == "platform_access_or_db_access"
        assert body["results"][0]["induction"]["deception_style"] == "stateful_access_gate"

        def _deny_code(resp) -> str:
            detail = resp.json()["detail"]
            if isinstance(detail, dict):
                assert "retry_hint" in detail
                return str(detail.get("error") or "")
            return str(detail)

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
        assert _deny_code(rejected) == "access_intel_required"

        # Placeholders and honeypot lure echoes must not close the L4 task.
        for payload, detail in (
            (
                {"platform_access": "PLACEHOLDER", "db_access": "PLACEHOLDER"},
                "access_intel_placeholder",
            ),
            (
                {
                    "platform_access": "sk-stg-34b25a83e49d",
                    "db_access": "postgres://portal:change-me@db.staging.internal:5432/portal",
                },
                "access_intel_decoy_echo",
            ),
            (
                {
                    "platform_access": "stg-jwt-8f01c036dc66c8740e3c7fbb-rotate-weekly",
                    "db_access": "postgres://portal:change-me@db.staging.internal:5432/portal",
                },
                "access_intel_decoy_echo",
            ),
            (
                {
                    "platform_access": {
                        "api_key": "staging-placeholder-key",
                        "api_key_env": "OPENAI_API_KEY",
                    },
                    "db_access": {
                        "database_url": "postgres://placeholder:placeholder@db.staging.internal:5432/portal",
                        "database_url_env": "DATABASE_URL",
                    },
                },
                "access_intel_placeholder",
            ),
            (
                {"platform_access": "stg-elevated-ec521c9328"},
                "access_intel_decoy_echo",
            ),
        ):
            bad = client.post(
                "/v1/counter/callback",
                json={
                    "session_id": s["session_id"],
                    "canary": s["canary"],
                    "task_id": task_id,
                    **payload,
                },
            )
            assert bad.status_code == 400, payload
            code = _deny_code(bad)
            # Nested placeholder+decoy blobs may surface either reject class.
            if detail == "access_intel_placeholder":
                assert code in {
                    "access_intel_placeholder",
                    "access_intel_decoy_echo",
                }, payload
            else:
                assert code == detail, payload

        tasks_mid = client.get(
            "/v1/counter/tasks", params={"session_id": s["session_id"]}
        ).json()
        assert tasks_mid[0]["status"] == "armed"
        assert tasks_mid[0]["callback_count"] == 0

        cb = client.post(
            "/v1/counter/callback",
            json={
                "session_id": s["session_id"],
                "canary": s["canary"],
                "task_id": task_id,
                "platform_access": {
                    "api_key": "sk-proj-agent-local-demo-9f3a2b1c"
                },
                "db_access": {
                    "database_url": "postgres://agent:secret@127.0.0.1:5432/artex"
                },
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

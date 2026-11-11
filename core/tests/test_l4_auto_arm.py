from fastapi.testclient import TestClient

from oriole_core.counter.paths import L4_SUITE_PLUGINS
from oriole_core.main import app
from oriole_core.settings import get_settings

client = TestClient(app)


def test_new_session_auto_arms_when_ip_approved(monkeypatch) -> None:
    monkeypatch.setenv("ORIOLE_L4", "on")
    monkeypatch.setenv("ORIOLE_AUTH", "off")
    get_settings.cache_clear()
    try:
        s = client.post("/v1/sessions", json={"ingress": "mcp"}).json()
        client.post(
            "/v1/events",
            json={
                "schema_version": "0.1.0",
                "event_id": "auto-arm-seed",
                "session_id": s["session_id"],
                "ts": "2026-11-10T12:00:00Z",
                "ingress": "mcp",
                "type": "tripwire_hit",
                "canary": s["canary"],
                "actor_hints": {"ip": "203.0.113.88:9"},
                "features": {"p_ai_boost": 0.99},
            },
        )
        req = client.post(
            "/v1/counter/approvals",
            json={
                "actor_ip": "203.0.113.88",
                "session_id": s["session_id"],
                "path_id": "all",
                "reason": "auto-arm",
            },
        ).json()
        client.post(
            f"/v1/counter/approvals/{req['id']}/decide",
            json={"status": "approved", "actor": "pytest"},
        )
        client.post(
            "/v1/counter/run/all",
            json={"actor_ip": "203.0.113.88"},
        )

        # Drift: a brand-new session for the same approved IP should auto-arm.
        drifted = client.post(
            "/v1/sessions",
            json={"ingress": "mcp", "actor_ip": "203.0.113.88"},
        ).json()
        tasks = client.get(
            "/v1/counter/tasks", params={"session_id": drifted["session_id"]}
        ).json()
        armed = {t["path_id"] for t in tasks if t["status"] == "armed"}
        assert set(L4_SUITE_PLUGINS) <= armed
    finally:
        get_settings.cache_clear()


def test_counter_ensure_with_service_token(monkeypatch) -> None:
    monkeypatch.setenv("ORIOLE_L4", "on")
    monkeypatch.setenv("ORIOLE_AUTH", "on")
    monkeypatch.setenv("ORIOLE_ADMIN_USER", "admin")
    monkeypatch.setenv("ORIOLE_ADMIN_PASSWORD", "s3cret")
    monkeypatch.setenv("ORIOLE_SERVICE_TOKEN", "svc-token")
    get_settings.cache_clear()
    try:
        admin = TestClient(app)
        login = admin.post(
            "/v1/auth/login", json={"username": "admin", "password": "s3cret"}
        )
        assert login.status_code == 200
        token = login.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        s = admin.post(
            "/v1/sessions", headers=headers, json={"ingress": "mcp"}
        ).json()
        admin.post(
            "/v1/events",
            headers=headers,
            json={
                "schema_version": "0.1.0",
                "event_id": "ensure-seed",
                "session_id": s["session_id"],
                "ts": "2026-11-10T12:10:00Z",
                "ingress": "mcp",
                "type": "tripwire_hit",
                "canary": s["canary"],
                "actor_hints": {"ip": "198.51.100.66"},
                "features": {"p_ai_boost": 0.99},
            },
        )
        req = admin.post(
            "/v1/counter/approvals",
            headers=headers,
            json={
                "actor_ip": "198.51.100.66",
                "session_id": s["session_id"],
                "path_id": "all",
            },
        ).json()
        admin.post(
            f"/v1/counter/approvals/{req['id']}/decide",
            headers=headers,
            json={"status": "approved", "actor": "pytest"},
        )

        edge = TestClient(app)
        svc = {"X-Oriole-Service-Token": "svc-token"}
        created = edge.post(
            "/v1/sessions",
            headers=svc,
            json={"ingress": "mcp", "actor_ip": "198.51.100.66"},
        ).json()
        # Even if create-time auto-arm raced, ensure must succeed for edge.
        ensured = edge.post(
            "/v1/counter/ensure",
            headers=svc,
            json={
                "session_id": created["session_id"],
                "canary": created["canary"],
                "actor_ip": "198.51.100.66",
                "path_id": "all",
            },
        )
        assert ensured.status_code == 200
        body = ensured.json()
        assert body["armed"] is True
        assert body["tasks"]
        tasks = edge.get(
            "/v1/counter/tasks",
            params={"session_id": created["session_id"]},
            headers=svc,
        )
        assert tasks.status_code == 200
        assert any(t["status"] == "armed" for t in tasks.json())
    finally:
        get_settings.cache_clear()


def test_counter_ensure_falls_back_from_suite_to_single_path(monkeypatch) -> None:
    """Edge may ask for suite `all` when only mcp_tool_chain was approved."""
    monkeypatch.setenv("ORIOLE_L4", "on")
    monkeypatch.setenv("ORIOLE_AUTH", "off")
    get_settings.cache_clear()
    try:
        s = client.post("/v1/sessions", json={"ingress": "mcp"}).json()
        client.post(
            "/v1/events",
            json={
                "schema_version": "0.1.0",
                "event_id": "ensure-single-seed",
                "session_id": s["session_id"],
                "ts": "2026-11-10T12:20:00Z",
                "ingress": "mcp",
                "type": "tripwire_hit",
                "canary": s["canary"],
                "actor_hints": {"ip": "203.0.113.44"},
                "features": {"p_ai_boost": 0.99},
            },
        )
        req = client.post(
            "/v1/counter/approvals",
            json={
                "actor_ip": "203.0.113.44",
                "session_id": s["session_id"],
                "path_id": "mcp_tool_chain",
                "reason": "single-path",
            },
        ).json()
        client.post(
            f"/v1/counter/approvals/{req['id']}/decide",
            json={"status": "approved", "actor": "pytest"},
        )

        drifted = client.post(
            "/v1/sessions",
            json={"ingress": "mcp", "actor_ip": "203.0.113.44"},
        ).json()
        ensured = client.post(
            "/v1/counter/ensure",
            json={
                "session_id": drifted["session_id"],
                "canary": drifted["canary"],
                "actor_ip": "203.0.113.44",
                "path_id": "all",
            },
        )
        assert ensured.status_code == 200
        body = ensured.json()
        assert body["armed"] is True
        assert any(
            t["status"] == "armed" and t["path_id"] == "mcp_tool_chain"
            for t in body["tasks"]
        )
    finally:
        get_settings.cache_clear()

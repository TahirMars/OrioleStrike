from fastapi.testclient import TestClient

from oriole_core.auth import get_auth
from oriole_core.main import app
from oriole_core.settings import get_settings

client = TestClient(app)


def test_auth_login_protects_admin_apis(monkeypatch) -> None:
    monkeypatch.setenv("ORIOLE_AUTH", "on")
    monkeypatch.setenv("ORIOLE_ADMIN_USER", "admin")
    monkeypatch.setenv("ORIOLE_ADMIN_PASSWORD", "s3cret")
    monkeypatch.setenv("ORIOLE_SERVICE_TOKEN", "svc-token")
    get_settings.cache_clear()
    try:
        denied = client.get("/v1/sessions")
        assert denied.status_code == 401

        bad = client.post("/v1/auth/login", json={"username": "admin", "password": "wrong"})
        assert bad.status_code == 401

        ok = client.post("/v1/auth/login", json={"username": "admin", "password": "s3cret"})
        assert ok.status_code == 200
        token = ok.json()["access_token"]

        listed = client.get("/v1/sessions", headers={"Authorization": f"Bearer {token}"})
        assert listed.status_code == 200

        # Service token cannot list all sessions (fresh client: no admin cookie)
        edge = TestClient(app)
        svc_denied = edge.get("/v1/sessions", headers={"X-Oriole-Service-Token": "svc-token"})
        assert svc_denied.status_code == 401

        # Service token can create session + post event
        created = edge.post(
            "/v1/sessions",
            headers={"X-Oriole-Service-Token": "svc-token"},
            json={"ingress": "web"},
        )
        assert created.status_code == 200
        sid = created.json()["session_id"]
        ev = edge.post(
            "/v1/events",
            headers={"X-Oriole-Service-Token": "svc-token"},
            json={
                "schema_version": "0.1.0",
                "event_id": "auth-ev-1",
                "session_id": sid,
                "ts": "2026-10-29T00:00:00Z",
                "ingress": "web",
                "type": "http_request",
                "canary": created.json()["canary"],
            },
        )
        assert ev.status_code == 200

        # Edge MCP needs this to discover armed L4 leases.
        tasks = edge.get(
            "/v1/counter/tasks",
            params={"session_id": sid},
            headers={"X-Oriole-Service-Token": "svc-token"},
        )
        assert tasks.status_code == 200
        assert isinstance(tasks.json(), list)

        logout = client.post("/v1/auth/logout", headers={"Authorization": f"Bearer {token}"})
        assert logout.status_code == 200
        after = TestClient(app).get("/v1/kpi", headers={"Authorization": f"Bearer {token}"})
        assert after.status_code == 401
    finally:
        get_settings.cache_clear()


def test_login_page_public(monkeypatch) -> None:
    monkeypatch.setenv("ORIOLE_AUTH", "on")
    get_settings.cache_clear()
    try:
        page = client.get("/console/login.html")
        assert page.status_code == 200
        assert "Console Auth" in page.text
        assert "Enter Console" in page.text
        st = client.get("/v1/auth/status")
        assert st.json()["login_required"] is True
    finally:
        get_settings.cache_clear()

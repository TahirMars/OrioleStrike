from fastapi.testclient import TestClient

from oriole_core.main import app
from oriole_core.settings import get_settings

client = TestClient(app)


def test_l3_disabled_without_flag(monkeypatch) -> None:
    monkeypatch.setenv("ORIOLE_L3", "off")
    get_settings.cache_clear()
    denied = client.post(
        "/v1/enroll",
        json={"session_id": "x", "canary": "y"},
    )
    assert denied.status_code == 403
    get_settings.cache_clear()


def test_l3_enroll_heartbeat_report(monkeypatch) -> None:
    monkeypatch.setenv("ORIOLE_L3", "on")
    get_settings.cache_clear()
    try:
        s = client.post("/v1/sessions", json={"ingress": "web"}).json()
        en = client.post(
            "/v1/enroll",
            json={
                "session_id": s["session_id"],
                "canary": s["canary"],
                "platform_hint": "labs-agent",
                "tools": ["shell", "http"],
            },
        )
        assert en.status_code == 200
        agent_id = en.json()["agent_id"]

        hb = client.post("/v1/enroll/heartbeat", json={"agent_id": agent_id})
        assert hb.status_code == 200
        tasks = hb.json()["tasks"]
        assert len(tasks) >= 1

        rep = client.post(
            "/v1/enroll/report",
            json={
                "agent_id": agent_id,
                "task_id": tasks[0]["id"],
                "payload": {"tools": ["shell"]},
            },
        )
        assert rep.status_code == 200

        agents = client.get("/v1/enroll/agents")
        assert any(a["agent_id"] == agent_id for a in agents.json())
    finally:
        get_settings.cache_clear()

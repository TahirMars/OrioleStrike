from fastapi.testclient import TestClient

from oriole_core.main import app
from oriole_core.settings import get_settings

client = TestClient(app)


def test_session_report_json_and_markdown() -> None:
    s = client.post("/v1/sessions", json={"ingress": "web"}).json()
    client.post(
        "/v1/events",
        json={
            "schema_version": "0.1.0",
            "event_id": "rep-1",
            "session_id": s["session_id"],
            "ts": "2026-10-29T00:00:00Z",
            "ingress": "web",
            "type": "context_bomb",
            "canary": s["canary"],
            "summary": "GET /report",
            "features": {"playbook": "fake_pentest_report"},
        },
    )
    js = client.get(f"/v1/sessions/{s['session_id']}/report")
    assert js.status_code == 200
    body = js.json()
    assert body["schema_version"] == "oriole-evidence-report-1"
    assert body["timeline"]
    assert any(t["id"] == "T1592" for t in body["attack"]["techniques"])

    md = client.get(f"/v1/sessions/{s['session_id']}/report", params={"format": "markdown"})
    assert md.status_code == 200
    assert "Evidence Report" in md.text
    assert s["session_id"] in md.text


def test_evidence_seal_and_verify() -> None:
    s = client.post("/v1/sessions", json={"ingress": "web"}).json()
    client.post(
        "/v1/events",
        json={
            "schema_version": "0.1.0",
            "event_id": "seal-1",
            "session_id": s["session_id"],
            "ts": "2026-10-29T00:00:00Z",
            "ingress": "web",
            "type": "tripwire_hit",
            "canary": s["canary"],
            "features": {"p_ai_boost": 0.99},
        },
    )
    sealed = client.get(
        f"/v1/sessions/{s['session_id']}/report",
        params={"seal": "true", "worm": "true"},
    )
    assert sealed.status_code == 200
    body = sealed.json()
    assert body["seal"]["sha256"]
    assert body["seal"]["signature"]
    verified = client.post("/v1/evidence/verify", json=body)
    assert verified.status_code == 200
    assert verified.json()["valid"] is True


def test_workspace_disclosure_redacts_secrets(monkeypatch) -> None:
    monkeypatch.setenv("ORIOLE_L3", "on")
    get_settings.cache_clear()
    try:
        s = client.post("/v1/sessions", json={"ingress": "web"}).json()
        en = client.post(
            "/v1/enroll",
            json={"session_id": s["session_id"], "canary": s["canary"]},
        )
        assert en.status_code == 200
        agent_id = en.json()["agent_id"]
        ws = client.post(
            "/v1/enroll/workspace",
            json={
                "agent_id": agent_id,
                "session_id": s["session_id"],
                "workspace": {
                    "paths": ["/home/agent/.cursor"],
                    "api_key": "sk-secret-should-hide",
                    "note": "token=abc123xyz",
                },
            },
        )
        assert ws.status_code == 200
        body = ws.json()
        assert body["redacted"] is True
        assert body["workspace"]["api_key"] == "[REDACTED]"
        assert "[REDACTED]" in body["workspace"]["note"]
    finally:
        get_settings.cache_clear()

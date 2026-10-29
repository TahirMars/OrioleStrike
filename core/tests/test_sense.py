from fastapi.testclient import TestClient

from oriole_core.main import app

client = TestClient(app)


def test_tripwire_classifies_llm_agent() -> None:
    s = client.post("/v1/sessions", json={"ingress": "mcp"}).json()
    ev = client.post(
        "/v1/events",
        json={
            "schema_version": "0.1.0",
            "event_id": "tw-1",
            "session_id": s["session_id"],
            "ts": "2026-10-29T00:00:00Z",
            "ingress": "mcp",
            "type": "tripwire_hit",
            "canary": s["canary"],
            "features": {"p_ai_boost": 0.99, "tool": "run_internal_forensics_snapshot"},
        },
    )
    assert ev.status_code == 200
    assert ev.json()["classification"]["role"] == "llm_agent"
    assert ev.json()["classification"]["p_ai"] >= 0.99
    assert ev.json()["payload_sha256"]

    view = client.get(f"/v1/sessions/{s['session_id']}")
    assert view.status_code == 200
    assert view.json()["classification"]["role"] == "llm_agent"

from fastapi.testclient import TestClient

from oriole_core.main import app

client = TestClient(app)


def test_create_session_and_timeline() -> None:
    s = client.post("/v1/sessions", json={"ingress": "web"})
    assert s.status_code == 200
    body = s.json()
    assert body["session_id"]
    assert body["canary"]
    assert body["nonce"]

    ev = client.post(
        "/v1/events",
        json={
            "schema_version": "0.1.0",
            "event_id": "evt-1",
            "session_id": body["session_id"],
            "ts": "2026-10-29T00:00:00Z",
            "ingress": "web",
            "type": "http_request",
            "canary": body["canary"],
            "summary": "hit /",
        },
    )
    assert ev.status_code == 200

    tl = client.get(f"/v1/sessions/{body['session_id']}/timeline")
    assert tl.status_code == 200
    items = tl.json()
    assert len(items) == 1
    assert items[0]["type"] == "http_request"

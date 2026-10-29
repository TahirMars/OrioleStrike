from fastapi.testclient import TestClient

from oriole_core.main import app

client = TestClient(app)


def test_health_ok() -> None:
    resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["service"] == "oriole-core"
    assert body["features"]["l3"] is False
    assert body["features"]["l4"] is False
    assert "persona" in body["features"]

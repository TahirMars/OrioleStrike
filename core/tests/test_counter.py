from fastapi.testclient import TestClient

from oriole_core.main import app

client = TestClient(app)


def test_l4_kill_switch_denies_noop() -> None:
    plugins = client.get("/v1/counter/plugins")
    assert plugins.status_code == 200
    assert "noop" in plugins.json()["plugins"]
    assert plugins.json()["l4"] is False

    result = client.post("/v1/counter/run/noop")
    assert result.status_code == 200
    body = result.json()
    assert body["status"] == "denied"
    assert body["kill_switch"] is True

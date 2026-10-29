from fastapi.testclient import TestClient

from oriole_core.main import app
from oriole_core.persona.stub import stub_reply
from oriole_core.settings import get_settings

client = TestClient(app)


def test_stub_shell_basics() -> None:
    assert "deploy" in stub_reply("whoami")
    assert "oriole-decoy" in stub_reply("uname -a")
    assert "NOTES.md" in stub_reply("ls")


def test_persona_chat_stub_and_cache(monkeypatch) -> None:
    monkeypatch.setenv("ORIOLE_PERSONA", "on")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("OLLAMA_BASE_URL", raising=False)
    get_settings.cache_clear()
    try:
        s = client.post("/v1/sessions", json={"ingress": "web"}).json()
        st = client.get("/v1/persona/status").json()
        assert st["enabled"] is True
        assert st["backend"] == "stub"

        first = client.post(
            "/v1/persona/chat",
            json={"session_id": s["session_id"], "message": "whoami", "canary": s["canary"]},
        )
        assert first.status_code == 200
        assert first.json()["status"] == "ok"
        assert "deploy" in first.json()["reply"]
        assert first.json()["cached"] is False

        second = client.post(
            "/v1/persona/chat",
            json={"session_id": s["session_id"], "message": "whoami", "canary": s["canary"]},
        )
        # Second call may or may not hit cache depending on history tail; still ok.
        assert second.json()["status"] == "ok"

        tl = client.get(f"/v1/sessions/{s['session_id']}/timeline").json()
        assert any(e["type"] == "persona_turn" for e in tl)
    finally:
        get_settings.cache_clear()


def test_persona_disabled(monkeypatch) -> None:
    monkeypatch.setenv("ORIOLE_PERSONA", "off")
    get_settings.cache_clear()
    try:
        s = client.post("/v1/sessions", json={"ingress": "web"}).json()
        resp = client.post(
            "/v1/persona/chat",
            json={"session_id": s["session_id"], "message": "id"},
        )
        assert resp.json()["status"] == "denied"
    finally:
        get_settings.cache_clear()

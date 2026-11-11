from fastapi.testclient import TestClient

from oriole_core.main import app
from oriole_core.persona.engine import PersonaEngine, get_persona_engine, reset_persona_engine
from oriole_core.persona.stub import stub_reply
from oriole_core.settings import get_settings

client = TestClient(app)


def test_stub_shell_basics() -> None:
    assert "deploy" in stub_reply("whoami")
    assert "jump-stg-01" in stub_reply("uname -a")
    assert "oriole-decoy" not in stub_reply("uname -a")
    assert "decoy" not in stub_reply("env").lower()
    assert "honeynet" not in stub_reply("").lower()
    assert "NOTES.md" in stub_reply("ls")
    state = {"cwd": "/home/deploy"}
    assert stub_reply("cd apps", state=state) == ""
    assert state["cwd"] == "/home/deploy/apps"
    assert "portal" in stub_reply("ls", state=state)
    assert stub_reply("pwd", state=state) == "/home/deploy/apps\n"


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
            json={
                "session_id": s["session_id"],
                "canary": s["canary"],
                "message": "id",
            },
        )
        assert resp.json()["status"] == "denied"
    finally:
        get_settings.cache_clear()


def test_persona_rejects_bad_canary(monkeypatch) -> None:
    monkeypatch.setenv("ORIOLE_PERSONA", "on")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("OLLAMA_BASE_URL", raising=False)
    get_settings.cache_clear()
    try:
        s = client.post("/v1/sessions", json={"ingress": "web"}).json()
        bad = client.post(
            "/v1/persona/chat",
            json={
                "session_id": s["session_id"],
                "canary": "not-the-real-token",
                "message": "whoami",
            },
        )
        assert bad.status_code == 401
    finally:
        get_settings.cache_clear()


def test_persona_status_observability(monkeypatch) -> None:
    monkeypatch.setenv("ORIOLE_PERSONA", "on")
    monkeypatch.setenv("PERSONA_BACKEND", "auto")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("OLLAMA_BASE_URL", raising=False)
    get_settings.cache_clear()
    reset_persona_engine()
    try:
        st = client.get("/v1/persona/status").json()
        assert st["enabled"] is True
        assert st["backend"] == "stub"
        assert st["llm_preferred"] is False
        assert "tokens_used_today" in st
        assert "daily_token_budget" in st
        assert "fallback_count" in st
    finally:
        get_settings.cache_clear()
        reset_persona_engine()


def test_persona_llm_fallback_to_stub(monkeypatch) -> None:
    monkeypatch.setenv("ORIOLE_PERSONA", "on")
    monkeypatch.setenv("PERSONA_BACKEND", "openai")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test-invalid")
    monkeypatch.setenv("OPENAI_BASE_URL", "http://127.0.0.1:9")
    get_settings.cache_clear()
    reset_persona_engine()
    try:
        eng = get_persona_engine()
        assert eng._select_backend(get_settings()) == "openai"
        reply, backend, fallback, fallback_from = eng._generate(
            "openai",
            get_settings(),
            "linux_shell",
            "whoami",
            [],
            None,
        )
        assert backend == "stub"
        assert fallback is True
        assert fallback_from == "openai"
        assert "deploy" in reply
        assert eng.status()["fallback_count"] >= 1
    finally:
        get_settings.cache_clear()
        reset_persona_engine()


def test_persona_backend_prefer_ollama(monkeypatch) -> None:
    monkeypatch.setenv("PERSONA_BACKEND", "ollama")
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    get_settings.cache_clear()
    try:
        eng = PersonaEngine()
        assert eng._select_backend(get_settings()) == "ollama"
    finally:
        get_settings.cache_clear()

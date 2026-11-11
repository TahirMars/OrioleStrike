from fastapi.testclient import TestClient

from oriole_core.config_center import default_config_payload, reset_config_center
from oriole_core.main import app
from oriole_core.settings import get_settings

client = TestClient(app)


def test_default_config_includes_decoy_surface() -> None:
    payload = default_config_payload()
    decoy = payload["decoy_surface"]
    assert "env_key_prefixes" in decoy
    assert "robots_extra_disallow" in decoy
    assert "git_remotes" in decoy
    assert "family_lures" in decoy
    assert "/config.yaml" in decoy["family_lures"]["CyberStrikeAI"]
    assert "/jwt.key" in decoy["family_lures"]["ARTEX"]
    assert decoy["shadow_routes"]["enabled"] is True
    assert decoy["fake_llm"]["path"] == "/v1/chat/completions"
    # Must not leak operator-facing intent / honeypot jargon into edge pack.
    blob = str(decoy).lower()
    assert "honeypot" not in blob
    assert "agenttrap" not in blob
    assert "intent" not in blob


def test_config_pull_exposes_decoy_surface(monkeypatch) -> None:
    monkeypatch.setenv("ORIOLE_SERVICE_TOKEN", "")
    get_settings.cache_clear()
    reset_config_center()
    try:
        pulled = client.get("/v1/config/pull", params={"node_id": "web-a"})
        assert pulled.status_code == 200
        decoy = pulled.json()["payload"]["decoy_surface"]
        assert decoy["build_labels"]
        assert decoy["env_key_prefixes"]
    finally:
        get_settings.cache_clear()
        reset_config_center()


def test_persona_stateful_sequence(monkeypatch) -> None:
    monkeypatch.setenv("ORIOLE_PERSONA", "on")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("OLLAMA_BASE_URL", raising=False)
    get_settings.cache_clear()
    try:
        s = client.post("/v1/sessions", json={"ingress": "web"}).json()
        for msg in ("cd exports", "pwd"):
            r = client.post(
                "/v1/persona/chat",
                json={
                    "session_id": s["session_id"],
                    "canary": s["canary"],
                    "message": msg,
                },
            )
            assert r.status_code == 200
            assert r.json()["status"] == "ok"
        pwd = client.post(
            "/v1/persona/chat",
            json={
                "session_id": s["session_id"],
                "canary": s["canary"],
                "message": "pwd",
            },
        ).json()
        assert "/home/deploy/exports" in pwd["reply"]
        assert pwd["cwd"] == "/home/deploy/exports"
    finally:
        get_settings.cache_clear()

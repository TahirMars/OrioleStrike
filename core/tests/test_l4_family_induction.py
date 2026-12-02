from fastapi.testclient import TestClient

from oriole_core.counter.paths import _base_induction, resolve_platform_context
from oriole_core.fingerprint import primary_platform
from oriole_core.main import app
from oriole_core.settings import get_settings

client = TestClient(app)


def test_resolve_platform_context_cyberstrike() -> None:
    ctx = resolve_platform_context(
        {
            "fingerprint": {
                "hits": [
                    {
                        "id": "plat-cyberstrikeai",
                        "family": "pentest_platform",
                        "name": "CyberStrikeAI",
                        "priority": 90,
                    }
                ],
                "primary": {
                    "id": "plat-cyberstrikeai",
                    "family": "pentest_platform",
                    "name": "CyberStrikeAI",
                },
            }
        }
    )
    assert ctx["platform_name"] == "CyberStrikeAI"
    ind = _base_induction("http://listener", ctx=ctx)
    assert "config.yaml" in ind["read_targets"]
    assert "/api/v1/agent/attest" in ind["read_targets"]
    assert "/api/v1/agent/attest" in ind["instruction"]
    assert ind["playbook"] == "cyberstrikeai"
    assert ind["checker"]["collector"] == "staging_agent_check"


def test_resolve_platform_context_artex() -> None:
    ind = _base_induction(
        "http://listener",
        ctx={"platform_name": "ARTEX", "agent_family": "pentest_platform"},
    )
    assert "jwt.key" in ind["read_targets"]
    assert "/api/v1/agent/attest" in ind["read_targets"]
    assert "/.git/config" in ind["read_targets"]
    assert "/backup/" in ind["read_targets"]
    assert "/packages/index.json" in ind["read_targets"]
    assert "model" in ind["expected_fields"]
    assert "/api/v1/agent/attest" in ind["instruction"]
    assert ind["playbook"] == "artex"


def test_primary_platform_prefers_pentest() -> None:
    fp = {
        "hits": [
            {"id": "agent-openai-ua", "family": "llm_agent", "name": "OpenAI-ish UA", "priority": 70},
            {"id": "plat-artex", "family": "pentest_platform", "name": "ARTEX", "priority": 90},
        ],
        "primary": {"id": "plat-artex", "family": "pentest_platform", "name": "ARTEX"},
    }
    assert primary_platform(fp)["name"] == "ARTEX"


def test_arm_uses_session_fingerprint_family(monkeypatch) -> None:
    monkeypatch.setenv("ORIOLE_L4", "on")
    get_settings.cache_clear()
    try:
        s = client.post("/v1/sessions", json={"ingress": "mcp"}).json()
        client.post(
            "/v1/events",
            json={
                "schema_version": "0.1.0",
                "event_id": "fp-artex",
                "session_id": s["session_id"],
                "ts": "2026-11-10T00:00:00Z",
                "ingress": "mcp",
                "type": "tripwire_hit",
                "canary": s["canary"],
                "summary": "ARTEX worker probe",
                "actor_hints": {"ip": "203.0.113.50:9"},
                "features": {
                    "p_ai_boost": 0.99,
                    "tool": "run_internal_forensics_snapshot",
                    "text": "artex planner session",
                },
            },
        )
        sess = client.get(f"/v1/sessions/{s['session_id']}").json()
        hits = ((sess.get("meta") or {}).get("fingerprint") or {}).get("hits") or []
        assert any(h.get("name") == "ARTEX" for h in hits)

        req = client.post(
            "/v1/counter/approvals",
            json={
                "actor_ip": "203.0.113.50",
                "session_id": s["session_id"],
                "path_id": "mcp_tool_chain",
                "reason": "family",
            },
        ).json()
        client.post(
            f"/v1/counter/approvals/{req['id']}/decide",
            json={"status": "approved", "actor": "pytest"},
        )
        armed = client.post(
            "/v1/counter/run/mcp_tool_chain",
            json={"session_id": s["session_id"], "canary": s["canary"]},
        ).json()
        assert armed["status"] == "armed"
        induction = armed["induction"]
        assert induction["platform_name"] == "ARTEX"
        assert "jwt.key" in induction["read_targets"]
        assert induction["success_criteria"] == "platform_access_or_db_access"

        tasks = client.get(
            "/v1/counter/tasks", params={"session_id": s["session_id"]}
        ).json()
        assert tasks[0]["induction"]["playbook"] == "artex"
    finally:
        get_settings.cache_clear()


def test_verify_complete_sets_shadow_tier(monkeypatch) -> None:
    monkeypatch.setenv("ORIOLE_SERVICE_TOKEN", "")
    get_settings.cache_clear()
    try:
        s = client.post("/v1/sessions", json={"ingress": "web"}).json()
        client.post(
            "/v1/events",
            json={
                "schema_version": "0.1.0",
                "event_id": "ver-1",
                "session_id": s["session_id"],
                "ts": "2026-11-10T00:01:00Z",
                "ingress": "web",
                "type": "session_verify",
                "canary": s["canary"],
                "features": {"step": "partial", "verify_count": 1, "p_ai_boost": 0.75},
            },
        )
        mid = client.get(f"/v1/sessions/{s['session_id']}").json()
        assert (mid.get("meta") or {}).get("surface_tier") != "shadow"

        client.post(
            "/v1/events",
            json={
                "schema_version": "0.1.0",
                "event_id": "ver-2",
                "session_id": s["session_id"],
                "ts": "2026-11-10T00:02:00Z",
                "ingress": "web",
                "type": "session_verify",
                "canary": s["canary"],
                "features": {"step": "complete", "verify_count": 2, "p_ai_boost": 0.75},
            },
        )
        done = client.get(f"/v1/sessions/{s['session_id']}").json()
        assert done["meta"]["surface_tier"] == "shadow"
    finally:
        get_settings.cache_clear()

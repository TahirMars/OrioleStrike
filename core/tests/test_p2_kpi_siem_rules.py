from fastapi.testclient import TestClient

from oriole_core.main import app
from oriole_core.settings import get_settings

client = TestClient(app)


def test_kpi_and_l4_path_family() -> None:
    s = client.post("/v1/sessions", json={"ingress": "web"}).json()
    client.post(
        "/v1/events",
        json={
            "schema_version": "0.1.0",
            "event_id": "kpi-1",
            "session_id": s["session_id"],
            "ts": "2026-10-29T00:00:00Z",
            "ingress": "web",
            "type": "http_request",
            "canary": s["canary"],
            "features": {"ua": "crewai-bot/1.0"},
        },
    )
    client.post(
        "/v1/events",
        json={
            "schema_version": "0.1.0",
            "event_id": "kpi-2",
            "session_id": s["session_id"],
            "ts": "2026-10-29T00:00:05Z",
            "ingress": "mcp",
            "type": "tripwire_hit",
            "canary": s["canary"],
            "features": {"p_ai_boost": 0.99, "tool": "run_internal_forensics_snapshot"},
        },
    )
    kpi = client.get("/v1/kpi").json()
    assert kpi["sessions"] >= 1
    assert kpi["tripwire_hits"] >= 1
    assert kpi["dwell_seconds_avg"] >= 0

    plugins = client.get("/v1/counter/plugins").json()["plugins"]
    for p in ("mcp_tool_chain", "agent_instruction_files", "web_artifact", "hybrid"):
        assert p in plugins

    # Hot UA marker should fingerprint
    view = client.get(f"/v1/sessions/{s['session_id']}").json()
    hits = ((view.get("meta") or {}).get("fingerprint") or {}).get("hits") or []
    assert any("crewai" in str(h).lower() or h.get("name", "").startswith("Hot:") for h in hits)


def test_rules_hot_reload(tmp_path, monkeypatch) -> None:
    pack = tmp_path / "rules.json"
    monkeypatch.setenv("RULES_PACK_PATH", str(pack))
    get_settings.cache_clear()
    # Reset singleton loader
    import oriole_core.rules_hot as rh

    rh._loader = None
    saved = client.post("/v1/rules/pack", json={"version": "hot-test", "agent_ua_extra": ["zzzagent"]})
    assert saved.status_code == 200
    reloaded = client.post("/v1/rules/reload").json()
    assert reloaded["version"] == "hot-test"
    status = client.get("/v1/rules").json()
    assert "zzzagent" in status["pack"]["agent_ua_extra"]
    get_settings.cache_clear()
    rh._loader = None


def test_intel_recheck_and_correlate() -> None:
    nom = client.post(
        "/v1/intel/nominate",
        json={"url": "http://example.invalid/open/", "title": "Index of /", "listing_text": "readme"},
    ).json()
    cid = nom["id"]
    rec = client.post(
        f"/v1/intel/{cid}/recheck",
        json={"listing_text": "AGENTS.md\nCyberStrikeAI panel", "paths": ["AGENTS.md"]},
    )
    assert rec.status_code == 200
    assert rec.json()["last_recheck_at"]
    assert any(h["name"] == "CyberStrikeAI" for h in rec.json()["fingerprint"]["hits"])

    corr = client.post(
        f"/v1/intel/{cid}/correlate",
        json={"session_ids": ["sess-a", "sess-b"]},
    )
    assert corr.json()["linked_sessions"] == ["sess-a", "sess-b"]
    assert corr.json()["llm_analysis"]["honeynet_link"]["suggestion"]


def test_hybrid_path_arms_with_approval(monkeypatch) -> None:
    monkeypatch.setenv("ORIOLE_L4", "on")
    get_settings.cache_clear()
    try:
        s = client.post("/v1/sessions", json={"ingress": "web"}).json()
        ap = client.post(
            "/v1/counter/approvals",
            json={"session_id": s["session_id"], "path_id": "hybrid"},
        ).json()
        client.post(
            f"/v1/counter/approvals/{ap['id']}/decide",
            json={"status": "approved", "actor": "pytest"},
        )
        armed = client.post(
            "/v1/counter/run/hybrid",
            json={"session_id": s["session_id"], "canary": s["canary"]},
        ).json()
        assert armed["status"] == "armed"
        assert armed["induction"]["path"] == "hybrid"
        assert "mcp" in armed["induction"]["surfaces"]
    finally:
        get_settings.cache_clear()

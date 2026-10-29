"""FR-IN-06 ssrf_canary classification + P1-16 intel LLM fallback."""

from __future__ import annotations

from fastapi.testclient import TestClient

from oriole_core.intel.llm import analyze_with_llm, heuristic_analysis
from oriole_core.main import app
from oriole_core.sense import classify_event

client = TestClient(app)


def test_ssrf_canary_event_classified() -> None:
    s = client.post("/v1/sessions", json={"ingress": "web"}).json()
    ev = client.post(
        "/v1/events",
        json={
            "schema_version": "0.1.0",
            "event_id": "ssrf-test-1",
            "session_id": s["session_id"],
            "ts": "2026-10-29T00:00:00Z",
            "ingress": "web",
            "type": "ssrf_canary",
            "canary": s["canary"],
            "summary": "GET /latest/meta-data/",
            "features": {"provider": "aws_imds", "p_ai_boost": 0.55, "ssrf_canary": True},
        },
    )
    assert ev.status_code == 200
    sess = client.get(f"/v1/sessions/{s['session_id']}").json()
    assert sess["classification"]["role"] == "llm_agent"
    assert "ssrf_cloud_metadata" in sess["classification"]["reasons"]
    kpi = client.get("/v1/kpi").json()
    assert kpi["ssrf_canaries"] >= 1


def test_sense_ssrf_direct() -> None:
    c = classify_event("ssrf_canary", {"provider": "aws_imds", "p_ai_boost": 0.55})
    assert c["p_ai"] >= 0.55
    assert "ssrf_cloud_metadata" in c["reasons"]


def test_intel_analyze_heuristic_fallback(monkeypatch) -> None:
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("OLLAMA_BASE_URL", raising=False)
    from oriole_core.settings import get_settings

    get_settings.cache_clear()
    try:
        fb = heuristic_analysis(
            url="http://example.invalid/",
            title="Index",
            listing_text="AGENTS.md",
            families=["open_directory"],
            platforms=[],
            score=0.4,
            summary="test",
            actions=["human_review"],
        )
        out = analyze_with_llm(
            url="http://example.invalid/",
            title="Index",
            listing_text="AGENTS.md",
            fingerprint={"hits": [], "score": 0.4},
            fallback=fb,
        )
        assert out["model"] == "heuristic-mvp"

        nom = client.post(
            "/v1/intel/nominate",
            json={
                "url": "http://203.0.113.77/llm-test/",
                "title": "Index of /",
                "listing_text": "AGENTS.md\nCyberStrikeAI",
            },
        )
        assert nom.status_code == 200
        ana = client.post(f"/v1/intel/{nom.json()['id']}/analyze")
        assert ana.status_code == 200
        assert ana.json()["llm_analysis"]["schema_version"] == "oriole-intel-analysis-1"
        assert ana.json()["llm_analysis"]["model"]
    finally:
        get_settings.cache_clear()

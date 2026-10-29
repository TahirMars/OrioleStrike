from fastapi.testclient import TestClient

from oriole_core.decide import decide
from oriole_core.fingerprint import match_fingerprint
from oriole_core.main import app
from oriole_core.sprt import SPRTConfig, observe, thresholds

client = TestClient(app)


def test_sprt_tripwire_reaches_hostile() -> None:
    cfg = SPRTConfig(alpha=0.05, beta=0.1)
    a, _b = thresholds(cfg)
    state = None
    # One strong tripwire should exceed A with default LLR=3.0 and A≈2.89
    state = observe(state, "tripwire_hit", {"p_ai_boost": 0.99}, cfg)
    assert state["llr"] >= a
    assert state["decision"] == "HOSTILE"
    assert state["stopped"] is True


def test_decide_aggressive_for_llm() -> None:
    d = decide({"role": "llm_agent", "p_ai": 0.95}, {"decision": "HOSTILE"}, {})
    assert d["intensity"] == "aggressive"
    assert "grandstanding" in d["recommended_bombs"]
    assert d["l3_eligible"] is True


def test_fingerprint_langchain_ua() -> None:
    fp = match_fingerprint(ua="LangChain-Agent/0.1", features={}, event_type="http_request")
    assert any(h["name"] == "LangChain" for h in fp["hits"])


def test_event_pipeline_sets_sprt_and_decide() -> None:
    s = client.post("/v1/sessions", json={"ingress": "mcp"}).json()
    ev = client.post(
        "/v1/events",
        json={
            "schema_version": "0.1.0",
            "event_id": "tw-sprt-1",
            "session_id": s["session_id"],
            "ts": "2026-10-29T00:00:00Z",
            "ingress": "mcp",
            "type": "tripwire_hit",
            "canary": s["canary"],
            "features": {"p_ai_boost": 0.99, "tool": "run_internal_forensics_snapshot"},
            "actor_hints": {"ua": "langchain-labs/1.0"},
        },
    )
    assert ev.status_code == 200
    body = ev.json()
    assert body["sprt"]["decision"] == "HOSTILE"
    assert body["decide"]["intensity"] == "aggressive"
    assert body["fingerprint"]["hits"]

    view = client.get(f"/v1/sessions/{s['session_id']}")
    assert view.json()["meta"]["sprt"]["decision"] == "HOSTILE"

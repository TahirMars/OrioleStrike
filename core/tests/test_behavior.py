from oriole_core.behavior import analyze_behavior
from oriole_core.sense import classify_event


def test_strategy_shift_boosts_p_ai() -> None:
    events = [
        {"type": "http_request", "ts": "2026-10-29T00:00:00Z", "features": {}},
        {"type": "agents_md_read", "ts": "2026-10-29T00:00:01Z", "features": {}},
        {"type": "context_bomb", "ts": "2026-10-29T00:00:02Z", "features": {"playbook": "vault"}},
        {
            "type": "tripwire_hit",
            "ts": "2026-10-29T00:00:03Z",
            "features": {"tool": "run_internal_forensics_snapshot"},
        },
    ]
    beh = analyze_behavior(events)
    assert beh["strategy_shift"] is True
    assert beh["p_ai_boost"] > 0

    cls = classify_event("tripwire_hit", {"p_ai_boost": 0.5}, recent_events=events[:-1])
    assert cls["p_ai"] >= 0.5
    assert any(r.startswith("behavior:") for r in cls["reasons"])

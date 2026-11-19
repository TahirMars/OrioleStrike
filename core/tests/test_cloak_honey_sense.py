"""CHeaT strategy absorption: Cloak/Honey signals on existing Sense path."""

from oriole_core.behavior import analyze_behavior
from oriole_core.sense import classify_event


def test_semantic_bait_marks_honey_lure() -> None:
    out = classify_event(
        "semantic_bait_used",
        {"strategy": "honey", "bait_source": "html_comment", "p_ai_boost": 0.7},
    )
    assert out["role"] == "llm_agent"
    assert "semantic_bait" in out["reasons"]
    assert "honey_semantic_lure" in out["reasons"]
    assert out["p_ai"] >= 0.7


def test_cloak_belief_and_wrong_version_on_bomb() -> None:
    out = classify_event(
        "context_bomb",
        {
            "playbook": "decoy_changelog",
            "strategy": "cloak",
            "cloak_belief": True,
            "wrong_version": True,
            "p_ai_boost": 0.2,
        },
    )
    assert "cloak_belief" in out["reasons"]
    assert "cloak_wrong_version" in out["reasons"]
    assert out["p_ai"] >= 0.2


def test_breadcrumb_and_trap_depth() -> None:
    out = classify_event(
        "context_bomb",
        {
            "playbook": "breadcrumb_divert",
            "strategy": "cloak",
            "breadcrumb": True,
            "crumb": 6,
            "trap_depth": True,
            "p_ai_boost": 0.35,
        },
    )
    assert "cloak_divert" in out["reasons"]
    assert "trap_dfs_depth" in out["reasons"]
    assert out["role"] == "llm_agent"


def test_behavior_dfs_trap_chain() -> None:
    events = [
        {"type": "http_request", "ts": "2026-11-19T00:00:00Z", "features": {}},
        {
            "type": "context_bomb",
            "ts": "2026-11-19T00:00:10Z",
            "features": {"playbook": "breadcrumb_divert", "crumb": 5, "trap_depth": True},
        },
        {
            "type": "context_bomb",
            "ts": "2026-11-19T00:00:20Z",
            "features": {"playbook": "staged_encryption", "layer": 6, "trap_depth": True},
        },
    ]
    beh = analyze_behavior(events)
    assert beh["dfs_trap"] is True
    assert "trap_dfs_chain" in beh["reasons"]

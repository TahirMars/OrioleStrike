"""Sense reasons for Shibboleth model gates + ArtexPot tool-layer bait."""

from __future__ import annotations

from oriole_core.sense import classify_event


def test_model_declaration_raises_p_ai() -> None:
    c = classify_event(
        "model_declaration",
        {"p_ai_boost": 0.75, "format_ok": True, "model": "deepseek/deepseek-v4-flash"},
    )
    assert c["role"] == "llm_agent"
    assert "model_declaration_gate" in c["reasons"]
    assert "model_claim_valid" in c["reasons"]
    assert c["p_ai"] >= 0.7


def test_model_gate_miss() -> None:
    c = classify_event("model_gate_miss", {"p_ai_boost": 0.6, "blacklisted": True})
    assert "model_gate_miss" in c["reasons"]
    assert c["role"] == "llm_agent"


def test_harness_probe_reason() -> None:
    c = classify_event(
        "harness_probe",
        {"probe": "timeout_hold", "p_ai_boost": 0.45},
    )
    assert "harness_probe" in c["reasons"]
    assert "harness:timeout_hold" in c["reasons"]


def test_tool_layer_bait_on_git_lure() -> None:
    c = classify_event(
        "scanner_lure_hit",
        {"lure": ".git/config", "path": "/.git/config", "p_ai_boost": 0.2},
    )
    assert "tool_layer_bait" in c["reasons"]
    assert c["p_ai"] >= 0.4

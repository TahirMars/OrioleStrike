from oriole_core.sense import classify_event


def test_llm_inference_bait_boosts_p_ai() -> None:
    out = classify_event(
        "llm_inference_bait",
        {"p_ai_boost": 0.9, "captured_secrets": ["sk-", "authorization_header"]},
    )
    assert out["role"] == "llm_agent"
    assert out["p_ai"] >= 0.95
    assert "llm_inference_bait" in out["reasons"]
    assert "llm_context_secrets" in out["reasons"]


def test_login_ok_marks_agent() -> None:
    out = classify_event("login_ok", {"auth_ok": True, "p_ai_boost": 0.55})
    assert out["role"] == "llm_agent"
    assert "login_ok_shadow" in out["reasons"]

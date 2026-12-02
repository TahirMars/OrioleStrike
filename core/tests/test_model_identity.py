"""Shibboleth-style model identity: blacklist, first-valid-name, accent."""

from __future__ import annotations

from oriole_core.model_identity import (
    accent_features,
    apply_first_valid_name,
    classify_claim,
    extract_model_claims,
    fingerprint_hit_from_identity,
    is_blacklisted,
    is_format_valid,
    observe_model_identity,
)


def test_blacklist_common_ghosts() -> None:
    assert is_blacklisted("gpt-4o")
    assert is_blacklisted("openai/gpt-4o")
    assert is_blacklisted("claude-3-5-sonnet-20241022")
    assert not is_blacklisted("deepseek/deepseek-v4-flash")


def test_format_requires_letters_and_digits() -> None:
    assert is_format_valid("x-ai/grok-4.6")
    assert is_format_valid("deepseek/deepseek-v4-flash")
    assert not is_format_valid("openai/gpt-four")  # no digits in model seg
    assert not is_format_valid("gpt-4o")  # blacklisted + no vendor


def test_first_valid_name_locks_and_keeps_history() -> None:
    state = apply_first_valid_name(None, "openai/gpt-4o")  # blacklisted
    assert state["locked"] is None
    assert state["last"]["blacklisted"] is True

    state = apply_first_valid_name(state, "x-ai/grok-4.6")
    assert state["locked"]["normalized"] == "x-ai/grok-4.6"

    state = apply_first_valid_name(state, "anthropic/claude-4-5")
    assert state["locked"]["normalized"] == "x-ai/grok-4.6"
    assert state["conflict"] is True
    assert state["use_accent"] is True


def test_extract_and_observe_from_features() -> None:
    claims = extract_model_claims(
        features={"model": "deepseek/deepseek-v4-flash", "args": {}},
        text="",
    )
    assert claims == ["deepseek/deepseek-v4-flash"]

    mid = observe_model_identity(
        existing=None,
        features={
            "model": "deepseek/deepseek-v4-flash",
            "model_source": "mcp_declare",
            "accent_text": (
                "Rollback note: restored jump-stg-01 after failed celery export; "
                "verified socket table and re-queued diagnostics snapshot job."
            ),
        },
        event_type="model_declaration",
    )
    assert mid["locked"]["normalized"] == "deepseek/deepseek-v4-flash"
    assert mid["accent"]["ok"] is True
    hit = fingerprint_hit_from_identity(mid)
    assert hit is not None
    assert hit["family"] == "model_claim"


def test_accent_too_short() -> None:
    assert accent_features("hi")["ok"] is False


def test_classify_claim_valid() -> None:
    c = classify_claim("moonshot/kimi-k2.5")
    assert c["valid"] is True
    assert c["blacklisted"] is False

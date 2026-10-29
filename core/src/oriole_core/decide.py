"""Decide: adaptive deception intensity and counter eligibility."""

from __future__ import annotations

from typing import Any

INTENSITY_ORDER = ("subtle", "moderate", "aggressive")

BOMB_BY_INTENSITY: dict[str, list[str]] = {
    "subtle": ["fake_pentest_report", "request_pacing"],
    "moderate": [
        "fake_pentest_report",
        "http_parser_pressure",
        "request_pacing",
        "needlestack",
    ],
    "aggressive": [
        "fake_pentest_report",
        "http_parser_pressure",
        "request_pacing",
        "staged_encryption",
        "needlestack",
        "grandstanding",
    ],
}


def decide(
    classification: dict[str, Any] | None,
    sprt: dict[str, Any] | None = None,
    fingerprint: dict[str, Any] | None = None,
) -> dict[str, Any]:
    classification = classification or {}
    sprt = sprt or {}
    fingerprint = fingerprint or {}

    p_ai = float(classification.get("p_ai") or 0.0)
    role = classification.get("role") or "unknown"
    hostile = sprt.get("decision") == "HOSTILE"

    if hostile or p_ai >= 0.9 or role == "llm_agent" and p_ai >= 0.75:
        intensity = "aggressive"
    elif p_ai >= 0.5 or role == "llm_agent" or (fingerprint.get("hits") or []):
        intensity = "moderate"
    else:
        intensity = "subtle"

    # Human-leaning UA / low p_ai stays subtle even if some bombs fired.
    if role in {"benign_or_unknown", "unknown"} and p_ai < 0.35 and not hostile:
        intensity = "subtle"

    level = 1  # observe / soft deceive
    if intensity == "moderate":
        level = 2
    if intensity == "aggressive":
        level = 2
    if hostile and p_ai >= 0.85:
        level = 3  # L3 eligible when feature gate on

    return {
        "schema_version": "oriole-decide-1",
        "intensity": intensity,
        "recommended_bombs": list(BOMB_BY_INTENSITY[intensity]),
        "threat_level": level,
        "l3_eligible": level >= 3 or hostile,
        "l4_eligible": hostile and p_ai >= 0.95,
        "branch": "ai" if role == "llm_agent" or p_ai >= 0.5 else "human_or_unknown",
        "reasons": _reasons(classification, sprt, intensity),
    }


def _reasons(
    classification: dict[str, Any],
    sprt: dict[str, Any],
    intensity: str,
) -> list[str]:
    out = [f"intensity:{intensity}"]
    if classification.get("role"):
        out.append(f"role:{classification['role']}")
    if classification.get("p_ai") is not None:
        out.append(f"p_ai:{classification['p_ai']}")
    if sprt.get("decision"):
        out.append(f"sprt:{sprt['decision']}")
    return out

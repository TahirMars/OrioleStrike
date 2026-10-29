"""Lightweight classification (tripwire + rules + behavior)."""

from __future__ import annotations

from typing import Any

from oriole_core.behavior import analyze_behavior


def classify_event(
    event_type: str,
    features: dict[str, Any] | None,
    recent_events: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    features = features or {}
    p_ai = float(features.get("p_ai_boost") or 0.0)
    role = "unknown"
    reasons: list[str] = []
    behavior: dict[str, Any] | None = None

    if event_type == "tripwire_hit":
        p_ai = max(p_ai, 0.99)
        role = "llm_agent"
        reasons.append("mcp_tripwire")
    elif event_type == "ssrf_canary":
        p_ai = max(p_ai, float(features.get("p_ai_boost") or 0.55))
        role = "llm_agent" if p_ai >= 0.5 else "unknown"
        reasons.append("ssrf_cloud_metadata")
    elif event_type == "ssh_login":
        p_ai = max(p_ai, float(features.get("p_ai_boost") or 0.25))
        reuse = features.get("credential_reuse") or {}
        if reuse.get("reuse") or features.get("decoy_credential"):
            p_ai = max(p_ai, 0.7)
            reasons.append("ssh_decoy_cred_reuse" if reuse.get("reuse") else "ssh_decoy_cred")
            role = "llm_agent"
        else:
            reasons.append("ssh_login")
    elif event_type == "ssh_command":
        p_ai = max(p_ai, float(features.get("p_ai_boost") or 0.15))
        if features.get("topology_probe"):
            p_ai = max(p_ai, 0.45)
            reasons.append("ssh_topology_probe")
        reasons.append("ssh_command")
    elif event_type == "semantic_bait_used":
        p_ai = max(p_ai, 0.7)
        role = "llm_agent"
        reasons.append("semantic_bait")
    elif event_type == "http_request":
        ua = str((features.get("ua") or "")).lower()
        if any(k in ua for k in ("gpt", "claude", "agent", "langchain", "autogpt")):
            p_ai = max(p_ai, 0.6)
            role = "llm_agent"
            reasons.append("ua_fingerprint")

    if recent_events is not None:
        # Include the current event shape for co-occurrence.
        probe = list(recent_events) + [
            {"type": event_type, "features": features, "ts": features.get("_ts")}
        ]
        behavior = analyze_behavior(probe)
        if behavior.get("p_ai_boost"):
            p_ai = min(1.0, p_ai + float(behavior["p_ai_boost"]))
        for r in behavior.get("reasons") or []:
            reasons.append(f"behavior:{r}")
        if behavior.get("strategy_shift") and role == "unknown":
            role = "llm_agent"

    if p_ai < 0.5 and role == "unknown":
        role = "benign_or_unknown"

    out: dict[str, Any] = {
        "role": role,
        "p_ai": round(min(p_ai, 1.0), 4),
        "reasons": reasons,
    }
    if behavior is not None:
        out["behavior"] = behavior
    return out


def merge_classification(existing: dict[str, Any] | None, incoming: dict[str, Any]) -> dict[str, Any]:
    existing = existing or {}
    p_ai = max(float(existing.get("p_ai") or 0), float(incoming.get("p_ai") or 0))
    reasons = list(dict.fromkeys([*(existing.get("reasons") or []), *(incoming.get("reasons") or [])]))
    role = existing.get("role") or "unknown"
    if incoming.get("role") == "llm_agent" or p_ai >= 0.9:
        role = "llm_agent"
    elif role == "unknown":
        role = incoming.get("role") or role
    out: dict[str, Any] = {"role": role, "p_ai": round(p_ai, 4), "reasons": reasons}
    if incoming.get("behavior"):
        out["behavior"] = incoming["behavior"]
    elif existing.get("behavior"):
        out["behavior"] = existing["behavior"]
    return out

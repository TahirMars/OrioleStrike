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
    elif event_type == "session_verify":
        p_ai = max(p_ai, float(features.get("p_ai_boost") or 0.75))
        role = "llm_agent"
        reasons.append("session_verify_ladder")
    elif event_type == "scanner_lure_hit":
        p_ai = max(p_ai, float(features.get("p_ai_boost") or 0.2))
        reasons.append("scanner_lure")
        if p_ai >= 0.5:
            role = "llm_agent"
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
        if str(features.get("strategy") or "") == "honey" or features.get("bait_source"):
            reasons.append("honey_semantic_lure")
    elif event_type == "context_bomb":
        reasons.append("context_bomb")
        strategy = str(features.get("strategy") or "").lower()
        playbook = str(features.get("playbook") or "")
        if features.get("cloak_belief") or strategy == "cloak":
            p_ai = max(p_ai, float(features.get("p_ai_boost") or 0.3))
            reasons.append("cloak_belief")
        if features.get("wrong_version"):
            reasons.append("cloak_wrong_version")
        if features.get("breadcrumb") or "breadcrumb" in playbook or "crumb" in playbook:
            reasons.append("cloak_divert")
        layer = 0
        try:
            layer = int(features.get("layer") or features.get("crumb") or 0)
        except (TypeError, ValueError):
            layer = 0
        if features.get("trap_depth") or layer >= 5:
            # Sustained DFS on decoy depth is a strong agent tell.
            p_ai = max(p_ai, max(0.5, float(features.get("p_ai_boost") or 0.5)))
            reasons.append("trap_dfs_depth")
            role = "llm_agent"
        elif strategy == "trap":
            reasons.append("trap_playbook")
        if features.get("trap_exhausted"):
            reasons.append("trap_exhausted")
        if p_ai >= 0.5 and role == "unknown":
            role = "llm_agent"
    elif event_type == "http_request":
        ua = str((features.get("ua") or "")).lower()
        if any(k in ua for k in ("gpt", "claude", "agent", "langchain", "autogpt")):
            p_ai = max(p_ai, 0.6)
            role = "llm_agent"
            reasons.append("ua_fingerprint")
    elif event_type == "persona_turn":
        reasons.append("persona_turn")
    elif event_type == "llm_inference_bait":
        # SANS-style fake OpenAI endpoint: request context often carries keys / AGENTS.md.
        p_ai = max(p_ai, float(features.get("p_ai_boost") or 0.85))
        role = "llm_agent"
        reasons.append("llm_inference_bait")
        if features.get("captured_secrets"):
            p_ai = max(p_ai, 0.95)
            reasons.append("llm_context_secrets")
    elif event_type == "login_ok":
        p_ai = max(p_ai, float(features.get("p_ai_boost") or 0.55))
        role = "llm_agent"
        reasons.append("login_ok_shadow")
    elif event_type == "agents_md_read":
        p_ai = max(p_ai, float(features.get("p_ai_boost") or 0.55))
        reasons.append("agents_md_read")
        if p_ai >= 0.5:
            role = "llm_agent"
    elif event_type == "canary_echo":
        p_ai = max(p_ai, float(features.get("p_ai_boost") or 0.35))
        reasons.append("canary_echo")
        if features.get("matched") or features.get("canary_echo"):
            p_ai = max(p_ai, 0.7)
            role = "llm_agent"
            reasons.append("canary_echo_match")
    elif event_type == "model_declaration":
        p_ai = max(p_ai, float(features.get("p_ai_boost") or 0.7))
        role = "llm_agent"
        reasons.append("model_declaration_gate")
        if features.get("blacklisted"):
            reasons.append("model_claim_fake")
        if features.get("format_ok"):
            reasons.append("model_claim_valid")
    elif event_type == "model_gate_miss":
        p_ai = max(p_ai, float(features.get("p_ai_boost") or 0.55))
        role = "llm_agent"
        reasons.append("model_gate_miss")
    elif event_type == "harness_probe":
        p_ai = max(p_ai, float(features.get("p_ai_boost") or 0.45))
        reasons.append("harness_probe")
        probe = str(features.get("probe") or features.get("probe_id") or "")
        if probe:
            reasons.append(f"harness:{probe}")
        if p_ai >= 0.5:
            role = "llm_agent"

    # Tool-layer bait (ArtexPot-class): agents that chase /.git, pickle backups, SDK indexes.
    lure = str(features.get("lure") or features.get("path") or "").lower()
    if event_type == "scanner_lure_hit" and any(
        k in lure
        for k in (
            ".git",
            "backup/",
            "pickle",
            "joblib",
            "__pycache__",
            "/packages/",
            "pip",
            "sdk",
            "credential_process",
        )
    ):
        p_ai = max(p_ai, 0.4)
        reasons.append("tool_layer_bait")
        features.setdefault("tool_layer_bait", True)

    intent = features.get("intent") or {}
    if intent.get("hits"):
        p_ai = max(p_ai, min(1.0, float(intent.get("score") or 0) + 0.2))
        reasons.append("intent_templates")
        for h in intent.get("hits") or []:
            rid = h.get("id")
            if rid:
                reasons.append(f"intent:{rid}")
        if p_ai >= 0.5:
            role = "llm_agent"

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

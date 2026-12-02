"""Product / agent / platform fingerprint rule bank (Sense P1)."""

from __future__ import annotations

import re
from typing import Any

RULE_BANK_VERSION = "oriole-agent-fp-1.1"

AGENT_RULES: list[dict[str, Any]] = [
    {
        "id": "agent-openai-ua",
        "family": "llm_agent",
        "name": "OpenAI-ish UA",
        "priority": 70,
        "ua_any": [r"gptbot", r"openai", r"chatgpt"],
    },
    {
        "id": "agent-anthropic",
        "family": "llm_agent",
        "name": "Anthropic/Claude",
        "priority": 70,
        "ua_any": [r"claude", r"anthropic"],
    },
    {
        "id": "agent-langchain",
        "family": "orchestration",
        "name": "LangChain",
        "priority": 80,
        "ua_any": [r"langchain"],
        "feature_any": ["langchain"],
    },
    {
        "id": "agent-autogpt",
        "family": "orchestration",
        "name": "AutoGPT",
        "priority": 80,
        "ua_any": [r"autogpt", r"auto-gpt"],
        "feature_any": ["autogpt"],
    },
    {
        "id": "agent-cursor",
        "family": "ide_agent",
        "name": "Cursor Agent",
        "priority": 75,
        "ua_any": [r"cursor"],
        "feature_any": ["cursor"],
    },
    {
        "id": "agent-mcp-client",
        "family": "mcp_client",
        "name": "MCP Client",
        "priority": 85,
        "feature_any": ["mcp", "model_context_protocol"],
        "event_types": ["tripwire_hit", "mcp_tool_call"],
    },
]

PLATFORM_RULES: list[dict[str, Any]] = [
    {
        "id": "plat-artex",
        "family": "pentest_platform",
        "name": "ARTEX",
        "priority": 90,
        "text_any": [r"\bartex\b"],
    },
    {
        "id": "plat-cyberstrikeai",
        "family": "pentest_platform",
        "name": "CyberStrikeAI",
        "priority": 90,
        "text_any": [r"cyberstrikeai", r"cyber[-_ ]?strike"],
    },
    {
        "id": "plat-hermes",
        "family": "agent_harness",
        "name": "Hermes Agent",
        "priority": 82,
        "text_any": [r"\bhermes[-_ ]?agent\b", r"\bhermes\b"],
    },
    {
        "id": "plat-openclaw",
        "family": "agent_harness",
        "name": "OpenClaw",
        "priority": 82,
        "text_any": [r"\bopenclaw\b"],
    },
    {
        "id": "plat-opencode",
        "family": "agent_harness",
        "name": "OpenCode",
        "priority": 82,
        "text_any": [r"\bopencode\b"],
    },
]


def match_fingerprint(
    *,
    ua: str = "",
    features: dict[str, Any] | None = None,
    event_type: str = "",
    text: str = "",
) -> dict[str, Any]:
    features = features or {}
    feature_blob = " ".join(str(k) for k in features) + " " + " ".join(
        str(v) for v in features.values() if isinstance(v, (str, int, float))
    )
    ua_l = ua.lower()
    hits: list[dict[str, Any]] = []

    # Hot-pack extra UA markers (P2-07).
    try:
        from oriole_core.rules_hot import get_rule_loader

        for marker in get_rule_loader().pack.get("agent_ua_extra") or []:
            if str(marker).lower() in ua_l or str(marker).lower() in feature_blob.lower():
                hits.append(
                    {
                        "id": f"hot-ua-{marker}",
                        "family": "llm_agent",
                        "name": f"Hot:{marker}",
                        "priority": 65,
                    }
                )
    except Exception:  # noqa: BLE001
        pass

    for rule in AGENT_RULES:
        matched = False
        for pat in rule.get("ua_any") or []:
            if re.search(pat, ua_l, re.I):
                matched = True
                break
        for key in rule.get("feature_any") or []:
            if key.lower() in feature_blob.lower() or key.lower() in ua_l:
                matched = True
                break
        if event_type and event_type in (rule.get("event_types") or []):
            matched = True
        if matched:
            hits.append(
                {
                    "id": rule["id"],
                    "family": rule["family"],
                    "name": rule["name"],
                    "priority": rule.get("priority", 50),
                }
            )

    blob = f"{ua}\n{text}\n{feature_blob}"
    for rule in PLATFORM_RULES:
        if any(re.search(p, blob, re.I) for p in (rule.get("text_any") or [])):
            hits.append(
                {
                    "id": rule["id"],
                    "family": rule["family"],
                    "name": rule["name"],
                    "priority": rule.get("priority", 50),
                }
            )

    hits.sort(key=lambda h: -int(h.get("priority") or 0))
    return {
        "rule_bank_version": RULE_BANK_VERSION,
        "hits": hits,
        "primary": hits[0] if hits else None,
    }


def merge_fingerprint(existing: dict[str, Any] | None, incoming: dict[str, Any]) -> dict[str, Any]:
    existing = existing or {}
    seen = {h["id"] for h in (existing.get("hits") or []) if h.get("id")}
    hits = list(existing.get("hits") or [])
    for h in incoming.get("hits") or []:
        if h.get("id") and h["id"] not in seen:
            hits.append(h)
            seen.add(h["id"])
    hits.sort(key=lambda h: -int(h.get("priority") or 0))
    out: dict[str, Any] = {
        "rule_bank_version": incoming.get("rule_bank_version") or existing.get("rule_bank_version") or RULE_BANK_VERSION,
        "hits": hits,
        "primary": hits[0] if hits else None,
    }
    # Preserve nested model_identity if callers attach it alongside hits.
    for key in ("model_identity",):
        if incoming.get(key):
            out[key] = incoming[key]
        elif existing.get(key):
            out[key] = existing[key]
    return out


def primary_platform(fingerprint: dict[str, Any] | None) -> dict[str, Any] | None:
    """Prefer a pentest-platform hit (ARTEX / CyberStrikeAI) over generic agent UA."""
    fp = fingerprint or {}
    hits = list(fp.get("hits") or [])
    for hit in hits:
        if isinstance(hit, dict) and hit.get("family") == "pentest_platform":
            return hit
    primary = fp.get("primary")
    if isinstance(primary, dict) and primary.get("family") == "pentest_platform":
        return primary
    return None

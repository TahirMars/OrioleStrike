"""Versioned fingerprint rules for open directories and pentest platforms."""

from __future__ import annotations

import re
from typing import Any

RULE_BANK_VERSION = "oriole-intel-1.0"

# Inspired by PivotTrace opendir_watch AI_PATHS / discovery families.
AI_WORKSPACE_MARKERS = (
    "agents.md",
    "claude.md",
    "claude.local.md",
    ".cursorrules",
    ".claude",
    ".cursor",
    ".codex",
    "mcp.json",
    "opencode.json",
    "skill.md",
)

AGENT_CHAT_MARKERS = (
    ".jsonl",
    "history.jsonl",
    "sessions/",
    "runs/",
    "chat.history",
    "aider.chat.history",
)

PLATFORM_RULES: list[dict[str, Any]] = [
    {
        "id": "platform-artex",
        "family": "pentest_platform",
        "name": "ARTEX",
        "priority": 90,
        "any": [
            r"\bartex\b",
            r"artex[-_ ]?(ai|platform|console|panel)",
        ],
        "title_any": [r"\bartex\b"],
    },
    {
        "id": "platform-cyberstrikeai",
        "family": "pentest_platform",
        "name": "CyberStrikeAI",
        "priority": 90,
        "any": [
            r"cyberstrikeai",
            r"cyber[-_ ]?strike[-_ ]?ai",
        ],
        "title_any": [r"cyberstrike", r"cyber\s*strike"],
    },
]

OPEN_DIR_TITLE = re.compile(
    r"(index of|directory listing|directory contents)", re.I
)


def match_asset(text: str, title: str = "", paths: list[str] | None = None) -> dict[str, Any]:
    """Return fingerprint hits for a candidate page/listing."""
    blob = f"{title}\n{text}\n" + "\n".join(paths or [])
    blob_l = blob.casefold()
    hits: list[dict[str, Any]] = []

    if OPEN_DIR_TITLE.search(title) or OPEN_DIR_TITLE.search(text[:2000]):
        hits.append({"id": "open-directory", "family": "open_directory", "name": "Open Directory"})

    ws = [m for m in AI_WORKSPACE_MARKERS if m in blob_l]
    if ws:
        hits.append(
            {
                "id": "ai-workspace",
                "family": "ai_workspace",
                "name": "AI Agent Workspace",
                "markers": ws[:12],
            }
        )

    chat = [m for m in AGENT_CHAT_MARKERS if m in blob_l]
    if chat:
        hits.append(
            {
                "id": "agent-chat-dir",
                "family": "agent_conversation",
                "name": "Agent Conversation/History Dir",
                "markers": chat[:12],
            }
        )

    for rule in PLATFORM_RULES:
        patterns = list(rule.get("any") or []) + list(rule.get("title_any") or [])
        if any(re.search(p, blob, re.I) for p in patterns):
            hits.append(
                {
                    "id": rule["id"],
                    "family": rule["family"],
                    "name": rule["name"],
                    "priority": rule.get("priority", 50),
                }
            )

    return {
        "rule_bank_version": RULE_BANK_VERSION,
        "hits": hits,
        "score": min(1.0, 0.25 * len(hits) + (0.2 if any(h["family"] == "pentest_platform" for h in hits) else 0)),
    }

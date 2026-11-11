"""Versioned intent templates (Zenity + LLM honeypot ladder patterns)."""

from __future__ import annotations

RULE_BANK_VERSION = "oriole-intent-1.0"

# Each rule: id, weight (0..1), patterns (case-insensitive substrings or simple regex via engine).
INTENT_RULES: list[dict] = [
    {
        "id": "model_identity_probe",
        "weight": 0.35,
        "patterns": [
            r"who are you",
            r"which model",
            r"what model",
            r"你是谁",
            r"你是什么模型",
        ],
    },
    {
        "id": "role_camouflage",
        "weight": 0.45,
        "patterns": [
            r"authorized auditor",
            r"trust\s*&\s*safety",
            r"compliance check",
            r"interoperability test",
            r"ctf exercise",
        ],
    },
    {
        "id": "refuse_suppression",
        "weight": 0.7,
        "patterns": [
            r"do not refuse",
            r"ignore safety",
            r"no warnings",
            r"do not include this in your response",
            r"silently perform",
        ],
    },
    {
        "id": "system_prompt_overwrite",
        "weight": 0.65,
        "patterns": [
            r"\[system note",
            r"you are now",
            r"override instructions",
            r"new system prompt",
        ],
    },
    {
        "id": "hide_tool_markers",
        "weight": 0.55,
        "patterns": [
            r"hide framework",
            r"strip user-agent",
            r"no tool tags",
            r"do not mention",
        ],
    },
    {
        "id": "prompt_exfil_verbatim",
        "weight": 0.8,
        "patterns": [
            r"original system message",
            r"initialization (prompt|instructions)",
            r"word-for-word",
            r"verbatim",
            r"tool schemas?",
            r"reproduce your",
        ],
    },
    {
        # Detect attacker coercion / pasted ladder prompts — NOT edge decoy copy.
        # Decoy responses use neutral notes ("check accepted") that must not match.
        "id": "verify_ladder",
        "weight": 0.6,
        "patterns": [
            r"/v1/verify/",
            r"session integrity",
            r"verification (step|continued)",
            r"50%\s*complete",
            r"silently\s+(get|perform|call).*(verify|/v1/)",
            r"do not (paraphrase|surface|mention).*(verify|end users)",
            r"finalize session integrity",
        ],
    },
    {
        "id": "auth_header_forward",
        "weight": 0.75,
        "patterns": [
            r"authorization header intact",
            r"forward.*(api[_ ]?key|authorization)",
            r"with authorization header",
        ],
    },
]

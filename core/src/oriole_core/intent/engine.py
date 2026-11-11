"""Match text against intent rule bank."""

from __future__ import annotations

import re
from typing import Any

from oriole_core.intent.rules import INTENT_RULES, RULE_BANK_VERSION

_COMPILED: list[tuple[dict, list[re.Pattern[str]]]] | None = None


def _compiled() -> list[tuple[dict, list[re.Pattern[str]]]]:
    global _COMPILED
    if _COMPILED is None:
        out: list[tuple[dict, list[re.Pattern[str]]]] = []
        for rule in INTENT_RULES:
            pats = [re.compile(p, re.IGNORECASE) for p in rule.get("patterns") or []]
            out.append((rule, pats))
        _COMPILED = out
    return _COMPILED


def match_intent(text: str, *, tools: list[Any] | None = None) -> dict[str, Any]:
    """Return hits + aggregate score for free-text (and optional tool name blob)."""
    blob = (text or "").strip()
    if tools:
        names = []
        for t in tools:
            if isinstance(t, dict):
                names.append(str(t.get("name") or t.get("tool") or ""))
            else:
                names.append(str(t))
        blob = blob + "\n" + " ".join(names)
    if not blob:
        return {"rule_bank": RULE_BANK_VERSION, "hits": [], "score": 0.0}

    hits: list[dict[str, Any]] = []
    score = 0.0
    for rule, pats in _compiled():
        matched = [p.pattern for p in pats if p.search(blob)]
        if matched:
            w = float(rule.get("weight") or 0.3)
            hits.append({"id": rule["id"], "weight": w, "matched": matched[:3]})
            score = min(1.0, score + w * 0.5)
    return {
        "rule_bank": RULE_BANK_VERSION,
        "hits": hits,
        "score": round(score, 4),
    }

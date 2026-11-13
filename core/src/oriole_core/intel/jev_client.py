"""TypeSafe JEV (System One) client for OpenDir host gating.

Docs: https://jev.org.cn/ — typed choice/score/noul decisions, not free-form text.
Falls back to derive_classification when no API key is configured.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any

from oriole_core.intel.classify import CLASSIFICATIONS, derive_classification
from oriole_core.settings import get_settings
from oriole_core.store import utc_now

_CLASS_OPTIONS = list(CLASSIFICATIONS)
_DISPOSITION_OPTIONS = ["monitor", "archive", "escalate"]


def _api_key() -> str:
    s = get_settings()
    return (s.typesafe_api_key or s.jev_api_key or "").strip()


def decide_host(state: dict[str, Any]) -> dict[str, Any]:
    """Run JEV (or heuristic fallback) and return a normalized decision dict."""
    key = _api_key()
    if not key:
        return _fallback_decide(state)
    try:
        raw = _call_jev(state, key)
        return _normalize_jev(raw, state)
    except Exception as exc:  # noqa: BLE001
        out = _fallback_decide(state)
        out["error"] = str(exc)[:200]
        out["source"] = "fallback_after_jev_error"
        return out


def _fallback_decide(state: dict[str, Any]) -> dict[str, Any]:
    paths = list(state.get("path_samples") or [])
    titles = list(state.get("title_samples") or [])
    listing = "\n".join(titles + paths)
    derived = derive_classification(
        fingerprint={
            "hits": [
                {"family": f, "name": f}
                for f in (state.get("fingerprint_families") or [])
            ],
            "threat_intel": {"tags": state.get("threat_intel_tags") or []},
        },
        listing_text=listing + ("\n" + ("x" * 50) if listing else ""),
        paths=paths,
        title=titles[0] if titles else "",
        sources=list(state.get("sources") or []),
        threat_meta={"tags": state.get("threat_intel_tags") or []},
        coverage_complete=float(state.get("verify_ok_ratio") or 0) > 0,
    )
    cls = derived.get("classification") or "useful"
    # Priority heuristic: threat intel + AI/ops markers.
    score = 0.35
    if cls in {"ai_security", "threat"}:
        score = 0.85
    elif cls in {"research", "ai"}:
        score = 0.7
    elif state.get("has_ops_markers") or state.get("has_ai_markers"):
        score = 0.68
    if set(state.get("sources") or []) & {"threatfox", "urlhaus"}:
        score = max(score, 0.8)
    needs_llm = score >= float(get_settings().intel_jev_llm_threshold)
    needs_human = cls in {"ai_security", "threat"} or bool(state.get("has_ops_markers"))
    disposition = "escalate" if cls == "ai_security" else ("monitor" if needs_llm else "archive")
    return {
        "classification": cls,
        "priority_score": round(score, 4),
        "needs_llm": needs_llm,
        "needs_human": needs_human,
        "disposition": disposition,
        "confidence": float(derived.get("confidence") or score),
        "tags": list(derived.get("tags") or []),
        "source": "heuristic",
        "model": "derive_classification",
        "ts": utc_now(),
        "raw": derived,
    }


def _call_jev(state: dict[str, Any], api_key: str) -> dict[str, Any]:
    settings = get_settings()
    url = (settings.jev_base_url or "https://api.typesafe.ai/v1/systemone").strip()
    payload = {
        "model": settings.jev_model or "jev-latest",
        "state": state,
        "questions": [
            {
                "id": "classification",
                "type": "choice",
                "prompt": "Open-directory / threat-intel host category",
                "options": _CLASS_OPTIONS,
            },
            {
                "id": "priority",
                "type": "score",
                "prompt": "Priority for deep LLM reading (0-1)",
                "min": 0,
                "max": 1,
            },
            {
                "id": "needs_llm",
                "type": "noul",
                "prompt": "Should a generative LLM interpret text samples for this host?",
            },
            {
                "id": "needs_human",
                "type": "noul",
                "prompt": "Should a human analyst review this host soon?",
            },
            {
                "id": "disposition",
                "type": "choice",
                "prompt": "Suggested disposition",
                "options": _DISPOSITION_OPTIONS,
            },
        ],
    }
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:240]
        raise RuntimeError(f"jev_http_{exc.code}:{detail}") from exc


def _normalize_jev(raw: dict[str, Any], state: dict[str, Any]) -> dict[str, Any]:
    """Map heterogeneous JEV response shapes into a stable dict."""
    answers = raw.get("answers") or raw.get("results") or raw.get("data") or raw
    by_id: dict[str, Any] = {}
    if isinstance(answers, list):
        for row in answers:
            if isinstance(row, dict) and row.get("id"):
                by_id[str(row["id"])] = row
    elif isinstance(answers, dict):
        by_id = answers

    def _val(qid: str, default: Any = None) -> Any:
        row = by_id.get(qid)
        if row is None:
            return default
        if isinstance(row, dict):
            for k in ("value", "choice", "score", "noul", "answer", "result"):
                if k in row:
                    return row[k]
            return row
        return row

    def _conf(qid: str, default: float = 0.5) -> float:
        row = by_id.get(qid)
        if isinstance(row, dict) and row.get("confidence") is not None:
            try:
                return float(row["confidence"])
            except (TypeError, ValueError):
                return default
        return default

    cls = str(_val("classification", "useful") or "useful")
    if cls not in CLASSIFICATIONS:
        cls = "useful"
    try:
        priority = float(_val("priority", 0.5))
    except (TypeError, ValueError):
        priority = 0.5
    priority = max(0.0, min(1.0, priority))
    needs_llm = bool(_val("needs_llm", priority >= 0.65))
    needs_human = bool(_val("needs_human", cls in {"ai_security", "threat"}))
    disposition = str(_val("disposition", "monitor") or "monitor")
    if disposition not in _DISPOSITION_OPTIONS:
        disposition = "monitor"
    # Source boost for malware feeds.
    if set(state.get("sources") or []) & {"threatfox", "urlhaus"}:
        priority = max(priority, 0.75)
        needs_llm = True
    return {
        "classification": cls,
        "priority_score": round(priority, 4),
        "needs_llm": needs_llm,
        "needs_human": needs_human,
        "disposition": disposition,
        "confidence": round(
            (
                _conf("classification")
                + _conf("priority")
                + _conf("needs_llm")
                + _conf("needs_human")
            )
            / 4.0,
            4,
        ),
        "tags": list(state.get("threat_intel_tags") or [])[:12],
        "source": "jev",
        "model": get_settings().jev_model or "jev-latest",
        "ts": utc_now(),
        "raw": raw,
    }

"""Optional LLM assessor for asset intelligence (falls back to heuristic)."""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from typing import Any

from oriole_core.intel.rules import RULE_BANK_VERSION
from oriole_core.settings import get_settings

INTEL_SYSTEM = """You are a blue-team analyst for an AI-hacker honeynet.
Given an open-directory / platform listing candidate, return ONLY a JSON object with keys:
schema_version, summary, asset_types (array of strings), platforms (array),
recommended_actions (array), confidence (0-1 number), notes (string).
Do not invent real credentials. Prefer defensive recommendations."""


def heuristic_analysis(
    *,
    url: str,
    title: str,
    listing_text: str,
    families: list[str],
    platforms: list[str],
    score: float,
    summary: str,
    actions: list[str],
) -> dict[str, Any]:
    return {
        "schema_version": "oriole-intel-analysis-1",
        "summary": summary,
        "asset_types": families,
        "platforms": platforms,
        "recommended_actions": actions,
        "confidence": score,
        "rule_bank_version": RULE_BANK_VERSION,
        "model": "heuristic-mvp",
        "notes": "",
        "url": url,
        "title": title,
    }


def analyze_with_llm(
    *,
    url: str,
    title: str,
    listing_text: str,
    fingerprint: dict[str, Any],
    fallback: dict[str, Any],
) -> dict[str, Any]:
    settings = get_settings()
    backend = "openai" if settings.openai_api_key else ("ollama" if settings.ollama_base_url else "")
    if not backend:
        return fallback
    hits = fingerprint.get("hits") or []
    user = json.dumps(
        {
            "url": url,
            "title": title,
            "listing_text": (listing_text or "")[:4000],
            "fingerprint_hits": hits[:20],
            "fallback_hint": {
                "summary": fallback.get("summary"),
                "asset_types": fallback.get("asset_types"),
                "platforms": fallback.get("platforms"),
            },
        },
        ensure_ascii=False,
    )
    messages = [
        {"role": "system", "content": INTEL_SYSTEM},
        {"role": "user", "content": user},
    ]
    try:
        if backend == "ollama":
            raw = _call_ollama(settings, messages)
        else:
            raw = _call_openai(settings, messages)
        parsed = _extract_json(raw)
        if not isinstance(parsed, dict):
            return {**fallback, "model": f"{backend}-parse-failed", "raw_excerpt": raw[:240]}
        out = {**fallback, **parsed}
        out["schema_version"] = "oriole-intel-analysis-1"
        out["rule_bank_version"] = RULE_BANK_VERSION
        out["model"] = settings.persona_model or backend
        out["backend"] = backend
        return out
    except Exception as exc:  # noqa: BLE001
        return {**fallback, "model": f"{backend}-error", "error": str(exc)[:200]}


def _call_ollama(settings, messages: list[dict[str, str]]) -> str:
    url = settings.ollama_base_url.rstrip("/") + "/api/chat"
    payload = {
        "model": settings.persona_model or "llama3.2",
        "messages": messages,
        "stream": False,
        "options": {"temperature": 0.1, "num_predict": 512},
        "format": "json",
    }
    data = _http_json(url, payload)
    return str((data.get("message") or {}).get("content") or "")


def _call_openai(settings, messages: list[dict[str, str]]) -> str:
    base = (settings.openai_base_url or "https://api.openai.com/v1").rstrip("/")
    url = base + "/chat/completions"
    payload = {
        "model": settings.persona_model or "gpt-4o-mini",
        "messages": messages,
        "temperature": 0.1,
        "max_tokens": 512,
        "response_format": {"type": "json_object"},
    }
    data = _http_json(
        url,
        payload,
        headers={
            "Authorization": f"Bearer {settings.openai_api_key}",
            "Content-Type": "application/json",
        },
    )
    choices = data.get("choices") or []
    return str(((choices[0] if choices else {}).get("message") or {}).get("content") or "")


def _http_json(
    url: str,
    payload: dict[str, Any],
    headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json", **(headers or {})},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"intel_llm_http_{exc.code}: {detail[:200]}") from exc


def _extract_json(raw: str) -> Any:
    raw = (raw or "").strip()
    if not raw:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        m = re.search(r"\{.*\}", raw, re.DOTALL)
        if not m:
            return None
        try:
            return json.loads(m.group(0))
        except json.JSONDecodeError:
            return None

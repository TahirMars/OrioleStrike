"""Optional LLM assessor for asset intelligence (falls back to heuristic)."""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from typing import Any

from oriole_core.intel.rules import RULE_BANK_VERSION
from oriole_core.settings import get_settings
from oriole_core.store import utc_now

INTEL_SYSTEM = """You are a blue-team analyst for an AI-hacker honeynet.
Given an open-directory / platform listing candidate, return ONLY a JSON object with keys:
schema_version, summary, asset_types (array of strings), platforms (array),
recommended_actions (array), confidence (0-1 number), notes (string).
Do not invent real credentials. Prefer defensive recommendations."""

HOST_BRIEF_SYSTEM = """You are a blue-team analyst for an AI-hacker honeynet.
You receive an IP-aggregated open-directory host card with selective TEXT samples only
(binaries are metadata-only). Return ONLY a JSON object with keys:
schema_version, summary, risk (low|medium|high), iocs (array of strings),
recommended_actions (array), sample_files (array of paths used), confidence (0-1),
notes (string). Do not invent credentials or claim to have read binary contents.
Do not finalize classification as irrelevant."""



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


def analyze_host_brief(
    *,
    ip: str,
    hostnames: list[str],
    sources: list[str],
    classification: str,
    jev: dict[str, Any],
    state: dict[str, Any],
    samples: list[dict[str, Any]],
) -> dict[str, Any]:
    """LLM interpretation for an IP host using selective text samples only."""
    text_samples = []
    meta_only = []
    for s in samples or []:
        path = str(s.get("path") or "")
        if s.get("content"):
            text_samples.append(
                {
                    "path": path,
                    "content": str(s.get("content") or "")[:8000],
                    "truncated": bool(s.get("truncated")),
                }
            )
        else:
            meta_only.append(
                {
                    "path": path,
                    "kind": s.get("kind") or "unknown",
                    "note": s.get("note") or s.get("error") or "no_body",
                    "bytes": s.get("bytes"),
                }
            )
    fallback = {
        "schema_version": "oriole-intel-host-brief-1",
        "summary": (
            f"Host {ip} with {state.get('url_count') or 0} URLs; "
            f"class={classification}; sources={','.join(sources or []) or 'n/a'}."
        ),
        "risk": "high" if classification in {"ai_security", "threat"} else "medium",
        "iocs": [ip, *(hostnames or [])][:12],
        "recommended_actions": ["human_review", "monitor_if_confirmed"],
        "sample_files": [t["path"] for t in text_samples][:12],
        "confidence": float((jev or {}).get("priority_score") or 0.4),
        "notes": "heuristic_host_brief",
        "model": "heuristic-mvp",
        "ts": utc_now(),
    }
    settings = get_settings()
    backend = "openai" if settings.openai_api_key else ("ollama" if settings.ollama_base_url else "")
    if not backend:
        return fallback
    user = json.dumps(
        {
            "ip": ip,
            "hostnames": hostnames[:10],
            "sources": sources,
            "classification_hint": classification,
            "jev": {
                "classification": (jev or {}).get("classification"),
                "priority_score": (jev or {}).get("priority_score"),
                "disposition": (jev or {}).get("disposition"),
            },
            "state": {
                "url_count": state.get("url_count"),
                "title_samples": (state.get("title_samples") or [])[:8],
                "path_samples": (state.get("path_samples") or [])[:30],
                "fingerprint_families": state.get("fingerprint_families") or [],
                "threat_intel_tags": state.get("threat_intel_tags") or [],
                "has_ai_markers": state.get("has_ai_markers"),
                "has_ops_markers": state.get("has_ops_markers"),
            },
            "text_samples": text_samples[:8],
            "binary_or_skipped": meta_only[:12],
        },
        ensure_ascii=False,
    )
    # Soft prompt budget (~32KB).
    if len(user) > 32000:
        user = user[:32000]
    messages = [
        {"role": "system", "content": HOST_BRIEF_SYSTEM},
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
        out["schema_version"] = "oriole-intel-host-brief-1"
        out["rule_bank_version"] = RULE_BANK_VERSION
        out["model"] = settings.persona_model or backend
        out["backend"] = backend
        out["sample_files"] = out.get("sample_files") or [t["path"] for t in text_samples][:12]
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

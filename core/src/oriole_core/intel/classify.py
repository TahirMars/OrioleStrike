"""Six-class open-directory classification (PivotTrace-aligned)."""

from __future__ import annotations

import re
from typing import Any

CLASSIFICATIONS = ("ai_security", "threat", "research", "ai", "useful", "irrelevant")
MONITORED_CLASSIFICATIONS = {"ai_security", "threat", "research", "ai"}
NOT_MONITORED_CLASSIFICATIONS = {"useful", "irrelevant"}
DERIVATION_VERSION = "oriole-classify-1"

_THREAT_PATH = re.compile(
    r"(payload|malware|beacon|c2[._-]|shell\.php|webshell|steal(er)?|phish|"
    r"ransomware|exploit|backdoor|dropper|loader\.bin)",
    re.I,
)
_RESEARCH_PATH = re.compile(
    r"(writeup|poc|cve-|lab|vuln|reverse|analysis|redteam|pentest.?report|"
    r"security.?research)",
    re.I,
)


def canonical_classification(value: str | None) -> str | None:
    if value == "ai_threat":
        value = "ai_security"
    return value if value in CLASSIFICATIONS else None


def derive_classification(
    *,
    fingerprint: dict[str, Any] | None,
    listing_text: str = "",
    paths: list[str] | None = None,
    title: str = "",
    coverage_complete: bool = False,
) -> dict[str, Any]:
    """Deterministic six-class label from fingerprint + listing evidence.

    Filename-only trees cannot reach threat / ai_security unless a strong
    platform fingerprint (ARTEX / CyberStrikeAI) acts as rules_confirmed.
    Model never auto-marks irrelevant without complete coverage + no signals.
    """
    fp = fingerprint or {}
    hits = list(fp.get("hits") or [])
    families = {str(h.get("family") or "") for h in hits}
    platforms = [h for h in hits if h.get("family") == "pentest_platform"]
    path_blob = "\n".join(paths or [])
    body = f"{title}\n{listing_text}\n{path_blob}"
    has_plaintext = bool((listing_text or "").strip()) and len((listing_text or "").strip()) > 40
    rules_confirmed = bool(platforms)

    threat_axis = False
    research_axis = False
    if has_plaintext or rules_confirmed:
        if _THREAT_PATH.search(body) or rules_confirmed and _THREAT_PATH.search(path_blob):
            threat_axis = True
        if _RESEARCH_PATH.search(body):
            research_axis = True
    # Strong platform exposure alone is security-relevant.
    if rules_confirmed:
        research_axis = True

    ai_axis = "ai_workspace" in families or "agent_conversation" in families
    # Filename-only gate: without plaintext and without platform rules, drop axes.
    if not has_plaintext and not rules_confirmed:
        threat_axis = False
        research_axis = False
        # Keep weak ai hint only as useful later — do not elevate to `ai`.
        ai_axis_elevated = False
    else:
        ai_axis_elevated = ai_axis

    reasons: list[str] = []
    if not has_plaintext and not rules_confirmed and (
        _THREAT_PATH.search(path_blob) or _RESEARCH_PATH.search(path_blob) or ai_axis
    ):
        reasons.append("filename_only_cannot_support_category")

    if (threat_axis or research_axis) and ai_axis_elevated:
        classification = "ai_security"
    elif threat_axis:
        classification = "threat"
    elif research_axis:
        classification = "research"
    elif ai_axis_elevated:
        classification = "ai"
    elif (
        coverage_complete
        and not families
        and not threat_axis
        and not research_axis
        and not ai_axis
        and has_plaintext
    ):
        classification = "irrelevant"
        reasons.append("irrelevant_requires_human_review")
    else:
        classification = "useful"

    tags: list[str] = []
    if threat_axis:
        tags.append("threat_content")
    if research_axis:
        tags.append("research_context")
    if ai_axis_elevated:
        tags.append("ai_task")
    for p in platforms:
        if p.get("name"):
            tags.append(str(p["name"]))

    return {
        "classification": classification,
        "classification_source": "model",
        "derivation_version": DERIVATION_VERSION,
        "review_required": classification == "irrelevant" or "filename_only_cannot_support_category" in reasons,
        "review_reasons": reasons,
        "tags": tags,
        "escalate": classification in {"ai_security", "threat"} and threat_axis,
        "axes": {
            "threat": threat_axis,
            "research": research_axis,
            "ai": ai_axis_elevated,
            "has_plaintext": has_plaintext,
            "rules_confirmed": rules_confirmed,
        },
    }


def default_monitor_interval(classification: str, *, threat_interval: int, normal_interval: int) -> int:
    if classification in {"ai_security", "threat"}:
        return max(60, threat_interval)
    return max(60, normal_interval)

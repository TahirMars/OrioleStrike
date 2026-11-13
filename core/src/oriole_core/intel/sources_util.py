"""Normalize / merge open-directory discovery source tags."""

from __future__ import annotations

import re
from typing import Any, Iterable

_SPLIT = re.compile(r"[+,|/]+")

# Stable display order for console chips (unknown ids append at end).
SOURCE_ORDER = (
    "fofa",
    "shodan",
    "threatfox",
    "urlhaus",
    "netlas",
    "leakix",
    "censys",
    "urlscan",
    "demo",
    "manual",
)

SOURCE_LABELS = {
    "fofa": "FOFA",
    "shodan": "Shodan",
    "threatfox": "ThreatFox",
    "urlhaus": "URLhaus",
    "netlas": "Netlas",
    "leakix": "LeakIX",
    "censys": "Censys",
    "urlscan": "urlscan",
    "demo": "Demo",
    "manual": "手动",
}


def merge_source_tags(*chunks: Any) -> list[str]:
    """Deduplicate source ids while preserving first-seen order."""
    ordered: list[str] = []
    seen: set[str] = set()
    for chunk in chunks:
        if chunk is None or chunk == "":
            continue
        if isinstance(chunk, str):
            parts: Iterable[str] = _SPLIT.split(chunk)
        elif isinstance(chunk, (list, tuple, set)):
            parts = chunk  # type: ignore[assignment]
        else:
            parts = [str(chunk)]
        for part in parts:
            sid = str(part or "").strip().lower()
            if not sid or sid in seen:
                continue
            seen.add(sid)
            ordered.append(sid)
    return ordered


def format_source_field(sources: list[str]) -> str:
    return "+".join(sources) if sources else "manual"


def source_labels(sources: list[str]) -> list[dict[str, str]]:
    return [
        {"id": sid, "label": SOURCE_LABELS.get(sid, sid)}
        for sid in sources
    ]


def rank_sources(sources: list[str]) -> list[str]:
    rank = {sid: i for i, sid in enumerate(SOURCE_ORDER)}
    return sorted(sources, key=lambda s: (rank.get(s, 100), s))

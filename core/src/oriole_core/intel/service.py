"""Asset intelligence service — durable candidates (SQLite/Postgres)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any
from uuid import uuid4

from oriole_core.intel.rules import RULE_BANK_VERSION, match_asset
from oriole_core.persist import get_db
from oriole_core.store import utc_now


@dataclass
class IntelCandidate:
    id: str
    url: str
    title: str = ""
    source: str = "manual"
    status: str = "nominated"
    listing_text: str = ""
    paths: list[str] = field(default_factory=list)
    fingerprint: dict[str, Any] = field(default_factory=dict)
    llm_analysis: dict[str, Any] | None = None
    created_at: str = ""
    updated_at: str = ""
    review_state: str = "pending"
    linked_sessions: list[str] = field(default_factory=list)
    last_recheck_at: str = ""


class IntelService:
    def __init__(self) -> None:
        self._items: dict[str, IntelCandidate] = {}
        self.reload()

    def reload(self) -> None:
        self._items = {}
        for row in get_db().load_intel():
            self._items[row["id"]] = IntelCandidate(**row)

    def _save(self, item: IntelCandidate) -> None:
        get_db().upsert_intel(asdict(item))

    def nominate(
        self,
        url: str,
        title: str = "",
        source: str = "manual",
        listing_text: str = "",
        paths: list[str] | None = None,
    ) -> IntelCandidate:
        now = utc_now()
        item = IntelCandidate(
            id=str(uuid4()),
            url=url,
            title=title,
            source=source,
            listing_text=listing_text,
            paths=paths or [],
            created_at=now,
            updated_at=now,
        )
        item.fingerprint = match_asset(listing_text or title, title=title, paths=item.paths)
        if item.fingerprint.get("hits"):
            item.status = "verified"
        self._items[item.id] = item
        self._save(item)
        return item

    def analyze(self, candidate_id: str) -> IntelCandidate | None:
        from oriole_core.intel.llm import analyze_with_llm, heuristic_analysis

        item = self._items.get(candidate_id)
        if not item:
            return None
        hits = item.fingerprint.get("hits") or []
        families = sorted({h.get("family") for h in hits if h.get("family")})
        platforms = [h.get("name") for h in hits if h.get("family") == "pentest_platform"]
        fallback = heuristic_analysis(
            url=item.url,
            title=item.title,
            listing_text=item.listing_text,
            families=families,
            platforms=platforms,
            score=float(item.fingerprint.get("score") or 0),
            summary=_summary(item, families),
            actions=_actions(families),
        )
        item.llm_analysis = analyze_with_llm(
            url=item.url,
            title=item.title,
            listing_text=item.listing_text,
            fingerprint=item.fingerprint,
            fallback=fallback,
        )
        item.llm_analysis["rule_bank_version"] = RULE_BANK_VERSION
        item.status = "analyzed"
        item.updated_at = utc_now()
        self._save(item)
        return item

    def review(self, candidate_id: str, state: str) -> IntelCandidate | None:
        item = self._items.get(candidate_id)
        if not item:
            return None
        if state not in {"pending", "useful", "irrelevant"}:
            raise ValueError("invalid review state")
        item.review_state = state
        if state == "irrelevant":
            item.status = "excluded"
        item.updated_at = utc_now()
        self._save(item)
        return item

    def list(self, status: str | None = None) -> list[IntelCandidate]:
        items = list(self._items.values())
        if status:
            items = [i for i in items if i.status == status]
        return sorted(items, key=lambda i: i.updated_at, reverse=True)

    def get(self, candidate_id: str) -> IntelCandidate | None:
        return self._items.get(candidate_id)

    def recheck(
        self, candidate_id: str, listing_text: str = "", paths: list[str] | None = None
    ) -> IntelCandidate | None:
        item = self._items.get(candidate_id)
        if not item:
            return None
        if listing_text:
            item.listing_text = listing_text
        if paths is not None:
            item.paths = paths
        item.fingerprint = match_asset(
            item.listing_text or item.title,
            title=item.title,
            paths=item.paths,
        )
        if item.fingerprint.get("hits") and item.status != "excluded":
            item.status = "verified"
        item.last_recheck_at = utc_now()
        item.updated_at = item.last_recheck_at
        self._save(item)
        return item

    def correlate_sessions(self, candidate_id: str, session_ids: list[str]) -> IntelCandidate | None:
        item = self._items.get(candidate_id)
        if not item:
            return None
        item.linked_sessions = list(dict.fromkeys([*item.linked_sessions, *session_ids]))
        if item.llm_analysis is None:
            item.llm_analysis = {}
        item.llm_analysis = dict(item.llm_analysis)
        item.llm_analysis["honeynet_link"] = {
            "sessions": item.linked_sessions,
            "suggestion": "consider_intensify_bombs_or_l3" if item.linked_sessions else None,
        }
        item.updated_at = utc_now()
        self._save(item)
        return item


def _summary(item: IntelCandidate, families: list[str]) -> str:
    if "pentest_platform" in families:
        names = [
            h.get("name")
            for h in (item.fingerprint.get("hits") or [])
            if h.get("family") == "pentest_platform"
        ]
        return f"Likely pentest platform exposure ({', '.join(n for n in names if n)}) at {item.url}"
    if "agent_conversation" in families:
        return f"Possible AI agent conversation/history directory at {item.url}"
    if "ai_workspace" in families:
        return f"Possible AI agent workspace markers at {item.url}"
    if "open_directory" in families:
        return f"Open directory listing candidate at {item.url}"
    return f"Unclassified intelligence candidate at {item.url}"


def _actions(families: list[str]) -> list[str]:
    actions = ["retain_evidence", "human_review"]
    if "pentest_platform" in families or "ai_workspace" in families:
        actions.append("monitor_reprobe")
        actions.append("correlate_honeynet_sessions")
    if "agent_conversation" in families:
        actions.append("priority_llm_deep_pass")
    return actions


_intel: IntelService | None = None


def get_intel_service() -> IntelService:
    global _intel
    if _intel is None:
        _intel = IntelService()
    return _intel


def reset_intel_service() -> None:
    global _intel
    _intel = None

"""Asset intelligence service — durable candidates (SQLite/Postgres)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any
from uuid import uuid4

from oriole_core.intel.classify import (
    CLASSIFICATIONS,
    classification_label,
    canonical_classification,
    default_monitor_interval,
    derive_classification,
)
from oriole_core.intel.rules import RULE_BANK_VERSION, match_asset
from oriole_core.intel.sources_util import format_source_field, merge_source_tags, source_labels
from oriole_core.persist import get_db
from oriole_core.settings import get_settings
from oriole_core.store import utc_now


@dataclass
class IntelCandidate:
    id: str
    url: str
    title: str = ""
    source: str = "manual"
    sources: list[str] = field(default_factory=list)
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
    classification: str = "unclassified"
    management_state: str = "pending"
    review_reason: str = ""
    excluded_at: str = ""
    classification_source: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)


def _norm_url(url: str) -> str:
    return (url or "").strip().rstrip("/")


class IntelService:
    def __init__(self) -> None:
        self._items: dict[str, IntelCandidate] = {}
        self.reload()

    def reload(self) -> None:
        self._items = {}
        for row in get_db().load_intel():
            evidence = row.get("evidence") or {}
            sources = merge_source_tags(
                (evidence or {}).get("sources"),
                row.get("source") or "manual",
            )
            cleaned = {
                "id": row["id"],
                "url": row.get("url") or "",
                "title": row.get("title") or "",
                "source": format_source_field(sources),
                "sources": sources,
                "status": row.get("status") or "nominated",
                "listing_text": row.get("listing_text") or "",
                "paths": row.get("paths") or [],
                "fingerprint": row.get("fingerprint") or {},
                "llm_analysis": row.get("llm_analysis"),
                "created_at": row.get("created_at") or "",
                "updated_at": row.get("updated_at") or "",
                "review_state": row.get("review_state") or "pending",
                "linked_sessions": row.get("linked_sessions") or [],
                "last_recheck_at": row.get("last_recheck_at") or "",
                "classification": row.get("classification") or "unclassified",
                "management_state": row.get("management_state") or "pending",
                "review_reason": row.get("review_reason") or "",
                "excluded_at": row.get("excluded_at") or "",
                "classification_source": row.get("classification_source") or "",
                "evidence": evidence,
            }
            self._items[cleaned["id"]] = IntelCandidate(**cleaned)

    def _save(self, item: IntelCandidate) -> None:
        item.sources = merge_source_tags(
            item.sources,
            item.source,
            (item.evidence or {}).get("sources"),
        )
        item.source = format_source_field(item.sources)
        evidence = dict(item.evidence or {})
        evidence["sources"] = item.sources
        item.evidence = evidence
        payload = asdict(item)
        payload.pop("sources", None)
        get_db().upsert_intel(payload)

    def _apply_model_classification(self, item: IntelCandidate, *, coverage_complete: bool = False) -> None:
        if item.classification_source == "human":
            return
        threat_meta = (item.evidence or {}).get("threat_intel") or {}
        derived = derive_classification(
            fingerprint=item.fingerprint,
            listing_text=item.listing_text,
            paths=item.paths,
            title=item.title,
            coverage_complete=coverage_complete,
            sources=item.sources or merge_source_tags(item.source),
            threat_meta=threat_meta if isinstance(threat_meta, dict) else {},
        )
        item.classification = derived["classification"] or "unclassified"
        item.classification_source = "model"
        item.evidence = {**(item.evidence or {}), "classification": derived}

    def nominate(
        self,
        url: str,
        title: str = "",
        source: str = "manual",
        listing_text: str = "",
        paths: list[str] | None = None,
        sources: list[str] | None = None,
        threat_intel: dict[str, Any] | None = None,
    ) -> IntelCandidate:
        now = utc_now()
        key = _norm_url(url)
        incoming = merge_source_tags(sources, source)
        existing = next((i for i in self._items.values() if _norm_url(i.url) == key), None)
        if existing:
            if title:
                existing.title = title
            existing.sources = merge_source_tags(existing.sources, existing.source, incoming)
            existing.source = format_source_field(existing.sources)
            if listing_text:
                existing.listing_text = listing_text
            if paths is not None:
                existing.paths = paths
            if threat_intel:
                prev = dict((existing.evidence or {}).get("threat_intel") or {})
                tags = merge_source_tags(prev.get("tags"), threat_intel.get("tags"))
                merged_ti = {**prev, **threat_intel, "tags": tags}
                existing.evidence = {**(existing.evidence or {}), "threat_intel": merged_ti}
            existing.fingerprint = match_asset(
                existing.listing_text or existing.title,
                title=existing.title,
                paths=existing.paths,
            )
            if (existing.evidence or {}).get("threat_intel"):
                existing.fingerprint = {
                    **existing.fingerprint,
                    "threat_intel": existing.evidence.get("threat_intel"),
                }
            if existing.fingerprint.get("hits") and existing.status != "excluded":
                existing.status = "verified"
            self._apply_model_classification(existing)
            existing.updated_at = now
            self._save(existing)
            self._link_host(existing)
            return existing

        item = IntelCandidate(
            id=str(uuid4()),
            url=url.strip(),
            title=title,
            source=format_source_field(incoming or ["manual"]),
            sources=incoming or ["manual"],
            listing_text=listing_text,
            paths=paths or [],
            created_at=now,
            updated_at=now,
            evidence={"threat_intel": threat_intel} if threat_intel else {},
        )
        item.fingerprint = match_asset(listing_text or title, title=title, paths=item.paths)
        if threat_intel:
            item.fingerprint = {**item.fingerprint, "threat_intel": threat_intel}
        if item.fingerprint.get("hits") or threat_intel:
            item.status = "verified"
        self._apply_model_classification(item)
        self._items[item.id] = item
        self._save(item)
        self._link_host(item)
        return item

    def _link_host(self, item: IntelCandidate) -> None:
        try:
            from oriole_core.intel.hosts import get_host_service

            get_host_service().link_candidate(item)
        except Exception:  # noqa: BLE001 — host aggregation must not break nominate
            pass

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
        # Optional LLM suggested class never overrides human; may hint tags only.
        suggested = canonical_classification(str(item.llm_analysis.get("suggested_classification") or ""))
        if suggested and item.classification_source != "human":
            item.evidence = {
                **(item.evidence or {}),
                "llm_suggested_classification": suggested,
            }
        self._apply_model_classification(item, coverage_complete=bool(item.evidence.get("fetched_at")))
        item.status = "analyzed"
        item.updated_at = utc_now()
        self._save(item)
        return item

    def review(self, candidate_id: str, state: str, reason: str = "") -> IntelCandidate | None:
        item = self._items.get(candidate_id)
        if not item:
            return None
        allowed = {"pending", "useful", "irrelevant", "acknowledged", "restore"}
        if state not in allowed:
            raise ValueError("invalid review state")
        reason = (reason or "").strip()

        if state == "irrelevant":
            if len(reason) < 2 or len(reason) > 1000:
                raise ValueError("review_reason_required")
            item.review_state = "irrelevant"
            item.status = "excluded"
            item.management_state = "excluded"
            item.review_reason = reason
            item.excluded_at = utc_now()
            item.classification = "irrelevant"
            item.classification_source = "human"
            self._pause_subs(candidate_id)
        elif state == "restore":
            if item.management_state != "excluded" and item.review_state != "irrelevant":
                raise ValueError("not_excluded")
            item.review_state = "pending"
            item.status = "verified" if item.fingerprint.get("hits") else "nominated"
            item.management_state = "pending"
            item.review_reason = reason or item.review_reason
            item.excluded_at = ""
            if item.classification == "irrelevant":
                item.classification = "useful"
                item.classification_source = "human"
        elif state == "useful":
            item.review_state = "useful"
            if item.management_state == "excluded":
                raise ValueError("restore_before_useful")
            if item.classification in {"unclassified", "irrelevant"} or item.classification_source != "human":
                if item.classification_source != "human":
                    item.classification = "useful"
                    item.classification_source = "human"
            if reason:
                item.review_reason = reason
        elif state == "acknowledged":
            item.review_state = "acknowledged"
            if reason:
                item.review_reason = reason
        else:  # pending
            item.review_state = "pending"

        item.updated_at = utc_now()
        self._save(item)
        return item

    def set_classification(self, candidate_id: str, classification: str, reason: str = "") -> IntelCandidate | None:
        item = self._items.get(candidate_id)
        if not item:
            return None
        cls = canonical_classification(classification)
        if not cls:
            raise ValueError("invalid_classification")
        if cls in {"threat", "ai_security"} and len((reason or "").strip()) < 10:
            raise ValueError("classification_reason_required")
        item.classification = cls
        item.classification_source = "human"
        if reason:
            item.review_reason = reason.strip()
        if cls == "irrelevant":
            item.management_state = "excluded"
            item.review_state = "irrelevant"
            item.status = "excluded"
            item.excluded_at = utc_now()
            self._pause_subs(candidate_id)
        item.updated_at = utc_now()
        self._save(item)
        return item

    def mark_monitored(self, candidate_id: str, *, paused: bool = False) -> IntelCandidate | None:
        item = self._items.get(candidate_id)
        if not item:
            return None
        if item.management_state == "excluded":
            raise ValueError("monitor_excluded_restore_review_first")
        item.management_state = "paused" if paused else "monitor"
        item.updated_at = utc_now()
        self._save(item)
        return item

    def verify(self, candidate_id: str) -> IntelCandidate | None:
        from oriole_core.intel.verify import fetch_listing

        item = self._items.get(candidate_id)
        if not item:
            return None
        result = fetch_listing(item.url)
        evidence = dict(item.evidence or {})
        evidence.update(result.evidence or {})
        evidence["fetched_at"] = utc_now()
        evidence["verify_ok"] = result.ok
        evidence["verify_error"] = result.error
        item.evidence = evidence
        if result.ok:
            item.listing_text = result.listing_text or item.listing_text
            if result.paths:
                item.paths = result.paths
            item.fingerprint = match_asset(
                item.listing_text or item.title,
                title=item.title,
                paths=item.paths,
            )
            if item.fingerprint.get("hits") and item.status != "excluded":
                item.status = "verified"
            self._apply_model_classification(item, coverage_complete=True)
            item.last_recheck_at = utc_now()
        item.updated_at = utc_now()
        self._save(item)
        self._link_host(item)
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
        self._apply_model_classification(item)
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

    def workspace(self) -> dict[str, Any]:
        from oriole_core.intel.monitor import get_intel_monitor
        from oriole_core.intel.verify import quota_snapshot

        items = self.list()
        subs = {s.candidate_id: s for s in get_intel_monitor().list_subs() if s.enabled}
        classification_counts: dict[str, int] = {c: 0 for c in CLASSIFICATIONS}
        classification_counts["unclassified"] = 0
        management_counts = {"pending": 0, "monitor": 0, "paused": 0, "excluded": 0}
        for i in items:
            cls = i.classification if i.classification in classification_counts else "unclassified"
            classification_counts[cls] = classification_counts.get(cls, 0) + 1
            ms = i.management_state if i.management_state in management_counts else "pending"
            management_counts[ms] = management_counts.get(ms, 0) + 1

        settings = get_settings()
        return {
            "classification_counts": classification_counts,
            "management_counts": management_counts,
            "verify_quota": quota_snapshot(),
            "defaults": {
                "monitor_interval": settings.intel_monitor_interval_seconds,
                "threat_interval": settings.intel_monitor_threat_interval_seconds,
            },
            "items": [self.view(i, monitored=i.id in subs) for i in items],
            "subscriptions": [
                {
                    "id": s.id,
                    "candidate_id": s.candidate_id,
                    "interval_seconds": s.interval_seconds,
                    "enabled": s.enabled,
                    "last_run_at": s.last_run_at,
                    "last_status": s.last_status,
                }
                for s in get_intel_monitor().list_subs()
            ],
            "alerts": [
                {
                    "id": a.id,
                    "ts": a.ts,
                    "kind": a.kind,
                    "candidate_id": a.candidate_id,
                    "message": a.message,
                    "detail": a.detail,
                }
                for a in get_intel_monitor().list_alerts(limit=50)
            ],
        }

    def view(self, item: IntelCandidate, *, monitored: bool | None = None) -> dict[str, Any]:
        analysis = item.llm_analysis or {}
        summary = analysis.get("summary") or ""
        if not summary:
            families = sorted({h.get("family") for h in (item.fingerprint.get("hits") or []) if h.get("family")})
            summary = _summary(item, families)
        worth = analysis.get("asset_types") or [
            h.get("name") for h in (item.fingerprint.get("hits") or []) if h.get("name")
        ]
        evidence_have = (item.evidence or {}).get("path_sample") or (item.paths or [])[:12]
        missing: list[str] = []
        if not item.listing_text:
            missing.append("缺少目录正文（可先核验）")
        if not analysis.get("summary"):
            missing.append("尚未 LLM/启发式分析")
        if item.management_state == "pending" and item.classification in {"ai_security", "threat", "research", "ai"}:
            missing.append("建议纳入监控")
        sources = merge_source_tags(item.sources, item.source, (item.evidence or {}).get("sources"))
        return {
            "id": item.id,
            "url": item.url,
            "title": item.title,
            "source": format_source_field(sources),
            "sources": sources,
            "source_labels": source_labels(sources),
            "status": item.status,
            "paths": item.paths,
            "fingerprint": item.fingerprint,
            "llm_analysis": item.llm_analysis,
            "summary": summary,
            "review_state": item.review_state,
            "linked_sessions": item.linked_sessions or [],
            "last_recheck_at": item.last_recheck_at or "",
            "created_at": item.created_at,
            "updated_at": item.updated_at,
            "classification": item.classification,
            "classification_label": classification_label(item.classification),
            "management_state": item.management_state,
            "review_reason": item.review_reason,
            "excluded_at": item.excluded_at,
            "classification_source": item.classification_source,
            "evidence": item.evidence or {},
            "monitored": bool(monitored) if monitored is not None else item.management_state == "monitor",
            "intel_card": {
                "worth_attention": worth[:8],
                "have_evidence": evidence_have[:12],
                "still_missing": missing,
            },
        }

    def subscribe_defaults(self, candidate_id: str) -> int:
        item = self.get(candidate_id)
        settings = get_settings()
        if not item:
            return settings.intel_monitor_interval_seconds
        return default_monitor_interval(
            item.classification,
            threat_interval=settings.intel_monitor_threat_interval_seconds,
            normal_interval=settings.intel_monitor_interval_seconds,
        )

    def _pause_subs(self, candidate_id: str) -> None:
        from oriole_core.intel.monitor import get_intel_monitor

        mon = get_intel_monitor()
        for sub in mon.list_subs():
            if sub.candidate_id == candidate_id and sub.enabled:
                mon.pause(sub.id)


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

"""IP-aggregated OpenDir host cards (JEV gate + LLM brief + human review)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from oriole_core.intel.classify import (
    CLASSIFICATIONS,
    classification_label,
    canonical_classification,
)
from oriole_core.intel.host_resolve import resolve_url_ip
from oriole_core.intel.sources_util import format_source_field, merge_source_tags, source_labels
from oriole_core.persist import get_db
from oriole_core.settings import get_settings
from oriole_core.store import utc_now

PIPELINE_STAGES = (
    "nominated",
    "verified",
    "jev_done",
    "sampled",
    "llm_done",
    "reviewed",
)


@dataclass
class IntelHost:
    ip: str
    hostnames: list[str] = field(default_factory=list)
    candidate_ids: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    classification: str = "unclassified"
    tags: list[str] = field(default_factory=list)
    jev: dict[str, Any] = field(default_factory=dict)
    priority_score: float = 0.0
    llm_brief: dict[str, Any] = field(default_factory=dict)
    samples: list[dict[str, Any]] = field(default_factory=list)
    review_state: str = "pending"
    review_reason: str = ""
    management_state: str = "pending"
    pipeline_stage: str = "nominated"
    classification_source: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)
    created_at: str = ""
    updated_at: str = ""


class HostService:
    def __init__(self) -> None:
        self._hosts: dict[str, IntelHost] = {}
        self.reload()

    def reload(self) -> None:
        self._hosts = {}
        for row in get_db().load_intel_hosts():
            host = IntelHost(
                ip=row.get("ip") or "",
                hostnames=list(row.get("hostnames") or []),
                candidate_ids=list(row.get("candidate_ids") or []),
                sources=merge_source_tags(row.get("sources")),
                classification=row.get("classification") or "unclassified",
                tags=list(row.get("tags") or []),
                jev=dict(row.get("jev") or {}),
                priority_score=float(row.get("priority_score") or 0),
                llm_brief=dict(row.get("llm_brief") or {}),
                samples=list(row.get("samples") or []),
                review_state=row.get("review_state") or "pending",
                review_reason=row.get("review_reason") or "",
                management_state=row.get("management_state") or "pending",
                pipeline_stage=row.get("pipeline_stage") or "nominated",
                classification_source=row.get("classification_source") or "",
                evidence=dict(row.get("evidence") or {}),
                created_at=row.get("created_at") or "",
                updated_at=row.get("updated_at") or "",
            )
            if host.ip:
                self._hosts[host.ip] = host

    def _save(self, host: IntelHost) -> None:
        host.sources = merge_source_tags(host.sources)
        host.hostnames = list(dict.fromkeys([h for h in host.hostnames if h]))
        host.candidate_ids = list(dict.fromkeys([c for c in host.candidate_ids if c]))
        get_db().upsert_intel_host(asdict(host))

    def get(self, ip: str) -> IntelHost | None:
        return self._hosts.get((ip or "").strip())

    def list(self) -> list[IntelHost]:
        return sorted(self._hosts.values(), key=lambda h: h.updated_at, reverse=True)

    def link_candidate(self, candidate) -> IntelHost | None:
        """Attach a URL candidate to its IP host card (create if needed)."""
        url = getattr(candidate, "url", "") or ""
        ip, hostname = resolve_url_ip(url)
        if not ip:
            return None
        now = utc_now()
        host = self._hosts.get(ip)
        if not host:
            host = IntelHost(ip=ip, created_at=now, updated_at=now, pipeline_stage="nominated")
            self._hosts[ip] = host
        if hostname:
            host.hostnames = list(dict.fromkeys([*host.hostnames, hostname]))
        cid = getattr(candidate, "id", "") or ""
        if cid and cid not in host.candidate_ids:
            host.candidate_ids.append(cid)
        host.sources = merge_source_tags(
            host.sources,
            getattr(candidate, "sources", None),
            getattr(candidate, "source", ""),
        )
        # Inherit best-effort classification until JEV runs.
        if host.classification_source != "human":
            cand_cls = getattr(candidate, "classification", "") or ""
            if cand_cls and cand_cls != "unclassified":
                if host.classification in {"", "unclassified", "useful"}:
                    host.classification = cand_cls
                    host.classification_source = "model"
        verified = bool((getattr(candidate, "evidence", None) or {}).get("verify_ok"))
        if verified and host.pipeline_stage == "nominated":
            host.pipeline_stage = "verified"
        host.updated_at = now
        self._save(host)
        return host

    def refresh_from_candidates(self, ip: str) -> IntelHost | None:
        from oriole_core.intel.service import get_intel_service

        host = self.get(ip)
        if not host:
            return None
        svc = get_intel_service()
        sources: list[str] = []
        tags: list[str] = []
        verify_ok = 0
        total = 0
        for cid in list(host.candidate_ids):
            item = svc.get(cid)
            if not item:
                continue
            total += 1
            sources = merge_source_tags(sources, item.sources, item.source)
            if (item.evidence or {}).get("verify_ok"):
                verify_ok += 1
            derived = (item.evidence or {}).get("classification") or {}
            for t in derived.get("tags") or []:
                if t and t not in tags:
                    tags.append(str(t))
            ti = (item.evidence or {}).get("threat_intel") or {}
            for t in ti.get("tags") or []:
                if t and str(t) not in tags:
                    tags.append(str(t))
        host.sources = sources
        host.tags = tags
        host.evidence = {
            **(host.evidence or {}),
            "verify_ok_count": verify_ok,
            "candidate_count": total,
            "verify_ok_ratio": (verify_ok / total) if total else 0.0,
        }
        if verify_ok and host.pipeline_stage == "nominated":
            host.pipeline_stage = "verified"
        host.updated_at = utc_now()
        self._save(host)
        return host

    def build_jev_state(self, ip: str) -> dict[str, Any]:
        from oriole_core.intel.service import get_intel_service

        host = self.refresh_from_candidates(ip) or self.get(ip)
        if not host:
            return {}
        svc = get_intel_service()
        titles: list[str] = []
        paths: list[str] = []
        families: list[str] = []
        threat_tags: list[str] = []
        ai_markers = False
        ops_markers = False
        for cid in host.candidate_ids[:40]:
            item = svc.get(cid)
            if not item:
                continue
            if item.title and item.title not in titles:
                titles.append(item.title[:120])
            for p in (item.paths or [])[:30]:
                if p not in paths:
                    paths.append(p[:120])
            for h in (item.fingerprint or {}).get("hits") or []:
                fam = str(h.get("family") or "")
                if fam and fam not in families:
                    families.append(fam)
                if fam in {"ai_workspace", "agent_conversation"}:
                    ai_markers = True
                if fam == "pentest_platform":
                    ops_markers = True
            ti = (item.evidence or {}).get("threat_intel") or {}
            for t in ti.get("tags") or []:
                if str(t) not in threat_tags:
                    threat_tags.append(str(t))
            blob = "\n".join([item.title or "", " ".join(item.paths or [])[:500]])
            low = blob.lower()
            if any(x in low for x in ("agents.md", "claude.md", ".cursor", "gemini.md")):
                ai_markers = True
            if any(x in low for x in ("beacon", "shellcode", "cobaltstrike", "sliver", "payload")):
                ops_markers = True
        return {
            "ip": host.ip,
            "hostnames": host.hostnames[:10],
            "sources": host.sources,
            "url_count": len(host.candidate_ids),
            "title_samples": titles[:8],
            "path_samples": paths[:40],
            "fingerprint_families": families,
            "threat_intel_tags": threat_tags[:20],
            "has_ai_markers": ai_markers,
            "has_ops_markers": ops_markers,
            "verify_ok_ratio": float((host.evidence or {}).get("verify_ok_ratio") or 0),
        }

    def run_jev(self, ip: str) -> IntelHost | None:
        from oriole_core.intel.jev_client import decide_host

        host = self.get(ip)
        if not host:
            return None
        if host.classification_source == "human":
            return host
        state = self.build_jev_state(ip)
        decision = decide_host(state)
        host.jev = decision
        cls = canonical_classification(str(decision.get("classification") or "")) or host.classification
        host.classification = cls if cls != "unclassified" else (cls or "useful")
        host.classification_source = str(decision.get("source") or "jev")
        host.priority_score = float(decision.get("priority_score") or 0)
        host.tags = list(dict.fromkeys([*(host.tags or []), *(decision.get("tags") or [])]))
        host.pipeline_stage = "jev_done"
        host.updated_at = utc_now()
        self._save(host)
        return host

    def run_sample(self, ip: str) -> IntelHost | None:
        from oriole_core.intel.sample_fetch import sample_host_files
        from oriole_core.intel.service import get_intel_service

        host = self.get(ip)
        if not host:
            return None
        svc = get_intel_service()
        candidates = [svc.get(cid) for cid in host.candidate_ids]
        candidates = [c for c in candidates if c]
        samples = sample_host_files(candidates)
        host.samples = samples
        host.pipeline_stage = "sampled"
        host.updated_at = utc_now()
        self._save(host)
        return host

    def run_analyze(self, ip: str) -> IntelHost | None:
        from oriole_core.intel.llm import analyze_host_brief

        host = self.get(ip)
        if not host:
            return None
        settings = get_settings()
        day = utc_now()[:10]
        usage = dict((host.evidence or {}).get("llm_quota") or {})
        # Global-ish quota tracked on a sentinel key via first host evidence is weak;
        # use settings day counter on db evidence bag of this service.
        quota = self._llm_quota_snapshot()
        if quota["used"] >= settings.intel_llm_host_daily_quota:
            host.evidence = {**(host.evidence or {}), "llm_skipped": "daily_quota"}
            host.updated_at = utc_now()
            self._save(host)
            return host

        state = self.build_jev_state(ip)
        brief = analyze_host_brief(
            ip=host.ip,
            hostnames=host.hostnames,
            sources=host.sources,
            classification=host.classification,
            jev=host.jev,
            state=state,
            samples=host.samples,
        )
        host.llm_brief = brief
        host.pipeline_stage = "llm_done"
        host.evidence = {
            **(host.evidence or {}),
            "llm_quota": {"day": day, **usage},
        }
        self._bump_llm_quota()
        host.updated_at = utc_now()
        self._save(host)
        return host

    def _llm_quota_snapshot(self) -> dict[str, int]:
        day = utc_now()[:10]
        meta = get_db().load_intel_meta("llm_host_quota") or {}
        if meta.get("day") != day:
            return {"day_match": 0, "used": 0}
        return {"day_match": 1, "used": int(meta.get("used") or 0)}

    def _bump_llm_quota(self) -> None:
        day = utc_now()[:10]
        meta = get_db().load_intel_meta("llm_host_quota") or {}
        if meta.get("day") != day:
            meta = {"day": day, "used": 0}
        meta["used"] = int(meta.get("used") or 0) + 1
        get_db().upsert_intel_meta("llm_host_quota", meta)

    def should_llm(self, host: IntelHost) -> bool:
        settings = get_settings()
        jev = host.jev or {}
        needs = bool(jev.get("needs_llm"))
        score = float(host.priority_score or jev.get("priority_score") or 0)
        return needs and score >= float(settings.intel_jev_llm_threshold)

    def run_pipeline(self, ip: str, *, force_llm: bool = False) -> IntelHost | None:
        host = self.run_jev(ip)
        if not host:
            return None
        if force_llm or self.should_llm(host):
            self.run_sample(ip)
            self.run_analyze(ip)
            host = self.get(ip)
        return host

    def run_due_pipeline(self, *, limit: int = 20) -> dict[str, Any]:
        ran = 0
        results: list[str] = []
        for host in self.list():
            if host.review_state == "irrelevant" or host.management_state == "excluded":
                continue
            if host.pipeline_stage in {"llm_done", "reviewed"} and host.jev:
                continue
            if host.pipeline_stage in {"nominated", "verified", "jev_done", "sampled"} or not host.jev:
                self.run_pipeline(host.ip)
                ran += 1
                results.append(host.ip)
            if ran >= limit:
                break
        return {"ran": ran, "ips": results}

    def review(self, ip: str, state: str, reason: str = "") -> IntelHost | None:
        host = self.get(ip)
        if not host:
            return None
        allowed = {"pending", "useful", "irrelevant", "acknowledged", "restore"}
        if state not in allowed:
            raise ValueError("invalid review state")
        reason = (reason or "").strip()
        if state == "irrelevant":
            if len(reason) < 2:
                raise ValueError("review_reason_required")
            host.review_state = "irrelevant"
            host.management_state = "excluded"
            host.classification = "irrelevant"
            host.classification_source = "human"
            host.review_reason = reason
        elif state == "restore":
            host.review_state = "pending"
            host.management_state = "pending"
            host.review_reason = reason or host.review_reason
            if host.classification == "irrelevant":
                host.classification = "useful"
                host.classification_source = "human"
        else:
            host.review_state = state
            if state in {"useful", "acknowledged"}:
                host.management_state = "pending" if host.management_state == "excluded" else host.management_state
        host.pipeline_stage = "reviewed"
        host.updated_at = utc_now()
        self._save(host)
        return host

    def set_classification(self, ip: str, classification: str, reason: str = "") -> IntelHost | None:
        host = self.get(ip)
        if not host:
            return None
        cls = canonical_classification(classification)
        if not cls:
            raise ValueError("invalid classification")
        host.classification = cls
        host.classification_source = "human"
        if reason:
            host.review_reason = reason
        host.updated_at = utc_now()
        self._save(host)
        return host

    def mark_monitored(self, ip: str, *, paused: bool = False) -> IntelHost | None:
        from oriole_core.intel.monitor import get_intel_monitor
        from oriole_core.intel.service import get_intel_service

        host = self.get(ip)
        if not host:
            return None
        if host.management_state == "excluded":
            raise ValueError("monitor_excluded_restore_review_first")
        host.management_state = "paused" if paused else "monitor"
        host.updated_at = utc_now()
        self._save(host)
        # Subscribe highest-value verified candidate under this IP.
        if not paused:
            svc = get_intel_service()
            mon = get_intel_monitor()
            best = None
            best_score = -1.0
            for cid in host.candidate_ids:
                item = svc.get(cid)
                if not item or item.management_state == "excluded":
                    continue
                score = float((item.fingerprint or {}).get("score") or 0)
                if (item.evidence or {}).get("verify_ok"):
                    score += 1
                if score > best_score:
                    best_score = score
                    best = item
            if best:
                try:
                    mon.subscribe(best.id, None)
                    svc.mark_monitored(best.id, paused=False)
                except Exception:  # noqa: BLE001
                    pass
        return host

    def view(self, host: IntelHost) -> dict[str, Any]:
        from oriole_core.intel.service import get_intel_service

        svc = get_intel_service()
        urls = []
        for cid in host.candidate_ids:
            item = svc.get(cid)
            if not item:
                continue
            urls.append(
                {
                    "id": item.id,
                    "url": item.url,
                    "title": item.title,
                    "classification": item.classification,
                    "sources": merge_source_tags(item.sources, item.source),
                    "verify_ok": bool((item.evidence or {}).get("verify_ok")),
                }
            )
        return {
            "ip": host.ip,
            "hostnames": host.hostnames,
            "candidate_ids": host.candidate_ids,
            "candidate_count": len(host.candidate_ids),
            "sources": host.sources,
            "source_labels": source_labels(host.sources),
            "source": format_source_field(host.sources),
            "classification": host.classification,
            "classification_label": classification_label(host.classification),
            "classification_source": host.classification_source,
            "tags": host.tags,
            "jev": host.jev,
            "priority_score": host.priority_score,
            "llm_brief": host.llm_brief,
            "samples": host.samples,
            "review_state": host.review_state,
            "review_reason": host.review_reason,
            "management_state": host.management_state,
            "pipeline_stage": host.pipeline_stage,
            "evidence": host.evidence,
            "created_at": host.created_at,
            "updated_at": host.updated_at,
            "urls": urls,
            "needs_llm": self.should_llm(host) if host.jev else False,
            "needs_human": bool((host.jev or {}).get("needs_human")),
        }

    def workspace(self) -> dict[str, Any]:
        hosts = self.list()
        classification_counts: dict[str, int] = {c: 0 for c in CLASSIFICATIONS}
        classification_counts["unclassified"] = 0
        stages: dict[str, int] = {s: 0 for s in PIPELINE_STAGES}
        pending_llm = 0
        pending_review = 0
        for h in hosts:
            key = h.classification if h.classification in classification_counts else "unclassified"
            classification_counts[key] = classification_counts.get(key, 0) + 1
            stages[h.pipeline_stage] = stages.get(h.pipeline_stage, 0) + 1
            if h.jev and self.should_llm(h) and h.pipeline_stage not in {"llm_done", "reviewed"}:
                pending_llm += 1
            if h.review_state == "pending" and h.pipeline_stage in {"jev_done", "sampled", "llm_done", "reviewed"}:
                pending_review += 1
            elif h.review_state == "pending" and (h.jev or {}).get("needs_human"):
                pending_review += 1
        return {
            "host_count": len(hosts),
            "classification_counts": classification_counts,
            "pipeline_stages": stages,
            "pending_llm": pending_llm,
            "pending_review": pending_review,
            "llm_quota": {
                **self._llm_quota_snapshot(),
                "limit": get_settings().intel_llm_host_daily_quota,
            },
        }


_hosts: HostService | None = None


def get_host_service() -> HostService:
    global _hosts
    if _hosts is None:
        _hosts = HostService()
    return _hosts


def reset_host_service() -> None:
    global _hosts
    _hosts = None

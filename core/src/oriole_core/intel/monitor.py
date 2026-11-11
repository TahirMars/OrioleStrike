"""Asset monitor: subscriptions + alerts (durable)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

from oriole_core.intel.rules import match_asset
from oriole_core.intel.service import get_intel_service
from oriole_core.persist import get_db
from oriole_core.settings import get_settings
from oriole_core.store import utc_now


@dataclass
class MonitorSub:
    id: str
    candidate_id: str
    interval_seconds: int = 3600
    enabled: bool = True
    created_at: str = ""
    last_run_at: str = ""
    last_status: str = "idle"


@dataclass
class Alert:
    id: str
    ts: str
    kind: str
    candidate_id: str
    message: str
    detail: dict[str, Any] = field(default_factory=dict)


class IntelMonitor:
    def __init__(self) -> None:
        self._subs: dict[str, MonitorSub] = {}
        self._alerts: list[Alert] = []
        self.reload()

    def reload(self) -> None:
        self._subs = {
            row["id"]: MonitorSub(**row) for row in get_db().load_monitor_subs()
        }
        self._alerts = [Alert(**row) for row in get_db().load_monitor_alerts()]

    def _save_sub(self, sub: MonitorSub) -> None:
        get_db().upsert_monitor_sub(asdict(sub))

    def subscribe(self, candidate_id: str, interval_seconds: int | None = None) -> MonitorSub:
        svc = get_intel_service()
        item = svc.get(candidate_id)
        if item and item.management_state == "excluded":
            raise ValueError("monitor_excluded_restore_review_first")
        if interval_seconds is None:
            interval_seconds = svc.subscribe_defaults(candidate_id)
        for existing in self._subs.values():
            if existing.candidate_id == candidate_id and existing.enabled:
                existing.interval_seconds = max(60, interval_seconds)
                self._save_sub(existing)
                svc.mark_monitored(candidate_id, paused=False)
                return existing
        # Re-enable a previously disabled sub for same candidate
        for existing in self._subs.values():
            if existing.candidate_id == candidate_id and not existing.enabled:
                existing.enabled = True
                existing.interval_seconds = max(60, interval_seconds)
                existing.last_status = "idle"
                self._save_sub(existing)
                svc.mark_monitored(candidate_id, paused=False)
                return existing
        sub = MonitorSub(
            id=str(uuid4()),
            candidate_id=candidate_id,
            interval_seconds=max(60, interval_seconds),
            created_at=utc_now(),
        )
        self._subs[sub.id] = sub
        self._save_sub(sub)
        svc.mark_monitored(candidate_id, paused=False)
        return sub

    def unsubscribe(self, sub_id: str) -> bool:
        sub = self._subs.get(sub_id)
        if not sub:
            return False
        sub.enabled = False
        self._save_sub(sub)
        item = get_intel_service().get(sub.candidate_id)
        if item and item.management_state == "monitor":
            get_intel_service().mark_monitored(sub.candidate_id, paused=True)
            # treat unsubscribe as leave pending if no other active sub
            if not any(s.candidate_id == sub.candidate_id and s.enabled for s in self._subs.values()):
                item.management_state = "pending"
                item.updated_at = utc_now()
                get_intel_service()._save(item)  # noqa: SLF001
        return True

    def pause(self, sub_id: str) -> MonitorSub | None:
        sub = self._subs.get(sub_id)
        if not sub:
            return None
        sub.enabled = False
        sub.last_status = "paused"
        self._save_sub(sub)
        get_intel_service().mark_monitored(sub.candidate_id, paused=True)
        return sub

    def resume(self, sub_id: str) -> MonitorSub | None:
        sub = self._subs.get(sub_id)
        if not sub:
            return None
        item = get_intel_service().get(sub.candidate_id)
        if item and item.management_state == "excluded":
            raise ValueError("monitor_excluded_restore_review_first")
        sub.enabled = True
        sub.last_status = "idle"
        self._save_sub(sub)
        get_intel_service().mark_monitored(sub.candidate_id, paused=False)
        return sub

    def list_subs(self) -> list[MonitorSub]:
        return sorted(self._subs.values(), key=lambda s: s.created_at, reverse=True)

    def get_sub(self, sub_id: str) -> MonitorSub | None:
        return self._subs.get(sub_id)

    def list_alerts(self, limit: int = 50) -> list[Alert]:
        return list(reversed(self._alerts[-limit:]))

    def due(self) -> list[MonitorSub]:
        now = datetime.now(timezone.utc)
        due: list[MonitorSub] = []
        for sub in self._subs.values():
            if not sub.enabled:
                continue
            if not sub.last_run_at:
                due.append(sub)
                continue
            try:
                last = datetime.fromisoformat(sub.last_run_at.replace("Z", "+00:00"))
            except ValueError:
                due.append(sub)
                continue
            if now - last >= timedelta(seconds=sub.interval_seconds):
                due.append(sub)
        return due

    def run_once(self, sub_id: str | None = None, *, live: bool | None = None) -> dict[str, Any]:
        settings = get_settings()
        do_live = settings.feature_on("oriole_intel_verify") if live is None else live
        targets = []
        if sub_id:
            sub = self._subs.get(sub_id)
            if sub:
                targets = [sub]
        else:
            targets = self.due()

        svc = get_intel_service()
        results: list[dict[str, Any]] = []
        for sub in targets:
            item = svc.get(sub.candidate_id)
            sub.last_run_at = utc_now()
            if not item:
                sub.last_status = "missing"
                self._save_sub(sub)
                alert = self._alert(
                    "candidate_missing",
                    sub.candidate_id,
                    "Monitored candidate no longer in store",
                    {"sub_id": sub.id},
                )
                results.append({"sub_id": sub.id, "status": "missing", "alert_id": alert.id})
                continue

            before = json_hits(item.fingerprint)
            before_paths = list(item.paths or [])

            if do_live:
                verified = svc.verify(sub.candidate_id)
                item = verified or item
                err = (item.evidence or {}).get("verify_error") or ""
                ok = bool((item.evidence or {}).get("verify_ok"))
                if not ok and err == "http_404":
                    sub.last_status = "vanished"
                    alert = self._alert(
                        "vanished",
                        item.id,
                        f"Live verify failed for {item.url}: {err}",
                        {"error": err, "sub_id": sub.id},
                    )
                    self._save_sub(sub)
                    results.append({"sub_id": sub.id, "status": "vanished", "alert_id": alert.id})
                    continue
                if not ok and err and err not in {
                    "verify_disabled",
                    "verify_quota_requests",
                    "verify_quota_bytes",
                }:
                    # Network / DNS / policy: alert then fall back to stored listing.
                    self._alert(
                        "fetch_failed",
                        item.id,
                        f"Live verify error for {item.url}: {err}",
                        {"error": err, "sub_id": sub.id},
                    )

            refreshed = match_asset(item.listing_text or item.title, title=item.title, paths=item.paths)
            after = json_hits(refreshed)
            changed = before != after or before_paths != list(item.paths or [])
            item.fingerprint = refreshed
            item.last_recheck_at = utc_now()
            item.updated_at = item.last_recheck_at
            svc._save(item)  # noqa: SLF001 — persist fingerprint refresh

            if not refreshed.get("hits") and before:
                sub.last_status = "vanished"
                alert = self._alert(
                    "fingerprint_vanished",
                    item.id,
                    f"Fingerprint hits cleared for {item.url}",
                    {"before": before},
                )
                results.append({"sub_id": sub.id, "status": "vanished", "alert_id": alert.id})
            elif changed:
                sub.last_status = "changed"
                alert = self._alert(
                    "fingerprint_changed",
                    item.id,
                    f"Fingerprint changed for {item.url}",
                    {"before": before, "after": after},
                )
                if item.linked_sessions:
                    self._alert(
                        "honeynet_link_suggest",
                        item.id,
                        "Linked honeynet sessions — consider intensify bombs/L3",
                        {"sessions": item.linked_sessions},
                    )
                results.append({"sub_id": sub.id, "status": "changed", "alert_id": alert.id})
            else:
                sub.last_status = "ok"
                results.append({"sub_id": sub.id, "status": "ok"})
            self._save_sub(sub)

        return {"ran": len(results), "results": results, "ts": utc_now()}

    def _alert(self, kind: str, candidate_id: str, message: str, detail: dict[str, Any]) -> Alert:
        alert = Alert(
            id=str(uuid4()),
            ts=utc_now(),
            kind=kind,
            candidate_id=candidate_id,
            message=message,
            detail=detail,
        )
        self._alerts.append(alert)
        get_db().insert_monitor_alert(asdict(alert))
        if len(self._alerts) > 500:
            self._alerts = self._alerts[-500:]
        return alert


def json_hits(fp: dict[str, Any] | None) -> list[str]:
    return sorted(str(h.get("id") or h.get("name") or "") for h in ((fp or {}).get("hits") or []))


_monitor: IntelMonitor | None = None


def get_intel_monitor() -> IntelMonitor:
    global _monitor
    if _monitor is None:
        _monitor = IntelMonitor()
    return _monitor


def reset_intel_monitor() -> None:
    global _monitor
    _monitor = None

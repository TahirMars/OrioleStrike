"""L4 approval queue (durable) — target identity is actor IP when available."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any
from uuid import uuid4

from oriole_core.persist import get_db
from oriole_core.store import utc_now


@dataclass
class ApprovalRecord:
    id: str
    session_id: str
    path_id: str
    status: str
    actor: str = ""
    reason: str = ""
    created_at: str = ""
    decided_at: str = ""
    meta: dict[str, Any] = field(default_factory=dict)

    @property
    def actor_ip(self) -> str:
        return str((self.meta or {}).get("actor_ip") or "").strip()


class ApprovalRegistry:
    def __init__(self) -> None:
        self._items: dict[str, ApprovalRecord] = {}
        self.reload()

    def reload(self) -> None:
        self._items = {row["id"]: ApprovalRecord(**row) for row in get_db().load_approvals()}

    def _save(self, rec: ApprovalRecord) -> None:
        get_db().upsert_approval(asdict(rec))

    def request(
        self,
        session_id: str = "",
        path_id: str = "",
        reason: str = "",
        meta: dict[str, Any] | None = None,
        *,
        actor_ip: str = "",
    ) -> ApprovalRecord:
        meta = dict(meta or {})
        ip = (actor_ip or str(meta.get("actor_ip") or "")).strip()
        if ip:
            meta["actor_ip"] = ip
        for existing in self._items.values():
            if existing.path_id != path_id or existing.status != "pending":
                continue
            if ip and existing.actor_ip == ip:
                return existing
            if session_id and existing.session_id == session_id and not ip:
                return existing
        rec = ApprovalRecord(
            id=str(uuid4()),
            session_id=session_id or "",
            path_id=path_id,
            status="pending",
            reason=reason,
            created_at=utc_now(),
            meta=meta,
        )
        self._items[rec.id] = rec
        self._save(rec)
        return rec

    def decide(self, approval_id: str, status: str, actor: str) -> ApprovalRecord | None:
        if status not in {"approved", "denied"}:
            raise ValueError("status must be approved|denied")
        rec = self._items.get(approval_id)
        if not rec:
            return None
        rec.status = status
        rec.actor = actor
        rec.decided_at = utc_now()
        self._save(rec)
        return rec

    def is_approved(
        self,
        session_id: str = "",
        path_id: str = "",
        *,
        actor_ip: str = "",
    ) -> bool:
        from oriole_core.counter.paths import approval_covers

        ip = (actor_ip or "").strip()
        for rec in self._items.values():
            if rec.status != "approved":
                continue
            if not approval_covers(rec.path_id, path_id):
                continue
            if ip and rec.actor_ip and rec.actor_ip == ip:
                return True
            if session_id and rec.session_id == session_id:
                return True
        return False

    def approved_path_for_actor(
        self,
        *,
        actor_ip: str = "",
        session_id: str = "",
    ) -> str | None:
        """Prefer suite approval (`all`), else the newest approved path for this actor."""
        from oriole_core.counter.paths import L4_SUITE_PATH_ID

        ip = (actor_ip or "").strip()
        hits: list[ApprovalRecord] = []
        for rec in self._items.values():
            if rec.status != "approved":
                continue
            if ip and rec.actor_ip and rec.actor_ip == ip:
                hits.append(rec)
            elif session_id and rec.session_id == session_id:
                hits.append(rec)
        if not hits:
            return None
        for rec in hits:
            if rec.path_id == L4_SUITE_PATH_ID:
                return L4_SUITE_PATH_ID
        hits.sort(key=lambda r: r.decided_at or r.created_at, reverse=True)
        return hits[0].path_id or None

    def list(self, status: str | None = None) -> list[ApprovalRecord]:
        items = list(self._items.values())
        if status:
            items = [i for i in items if i.status == status]
        return sorted(items, key=lambda r: r.created_at, reverse=True)

    def get(self, approval_id: str) -> ApprovalRecord | None:
        return self._items.get(approval_id)


approval_registry = ApprovalRegistry()


def reset_approval_registry() -> None:
    approval_registry.reload()

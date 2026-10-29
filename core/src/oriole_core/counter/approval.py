"""L4 approval queue (durable)."""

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
        session_id: str,
        path_id: str,
        reason: str = "",
        meta: dict[str, Any] | None = None,
    ) -> ApprovalRecord:
        for existing in self._items.values():
            if (
                existing.session_id == session_id
                and existing.path_id == path_id
                and existing.status == "pending"
            ):
                return existing
        rec = ApprovalRecord(
            id=str(uuid4()),
            session_id=session_id,
            path_id=path_id,
            status="pending",
            reason=reason,
            created_at=utc_now(),
            meta=meta or {},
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

    def is_approved(self, session_id: str, path_id: str) -> bool:
        return any(
            r.session_id == session_id and r.path_id == path_id and r.status == "approved"
            for r in self._items.values()
        )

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

"""Session/event/audit store with durable backend (SQLite/Postgres)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from threading import Lock
from typing import Any


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class SessionRecord:
    session_id: str
    canary: str
    nonce: str
    ingress: str
    created_at: str
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class EventRecord:
    event_id: str
    session_id: str
    ts: str
    ingress: str
    type: str
    raw: dict[str, Any]


@dataclass
class AuditEntry:
    id: str
    ts: str
    action: str
    actor: str
    detail: dict[str, Any]


class MemoryStore:
    def __init__(self) -> None:
        self._lock = Lock()
        self.sessions: dict[str, SessionRecord] = {}
        self.events: list[EventRecord] = []
        self.audits: list[AuditEntry] = []
        self.backend: str = "memory"

    def put_session(self, record: SessionRecord) -> None:
        with self._lock:
            self.sessions[record.session_id] = record

    def get_session(self, session_id: str) -> SessionRecord | None:
        with self._lock:
            return self.sessions.get(session_id)

    def update_session_meta(self, session_id: str, patch: dict[str, Any]) -> SessionRecord | None:
        with self._lock:
            sess = self.sessions.get(session_id)
            if sess is None:
                return None
            sess.meta.update(patch)
            return sess

    def append_event(self, record: EventRecord) -> None:
        with self._lock:
            self.events.append(record)

    def list_events(self, session_id: str | None = None) -> list[EventRecord]:
        with self._lock:
            if session_id is None:
                return list(self.events)
            return [e for e in self.events if e.session_id == session_id]

    def append_audit(self, entry: AuditEntry) -> None:
        with self._lock:
            self.audits.append(entry)

    def list_audits(self) -> list[AuditEntry]:
        with self._lock:
            return list(self.audits)

    def list_sessions(self) -> list[SessionRecord]:
        with self._lock:
            return sorted(self.sessions.values(), key=lambda s: s.created_at, reverse=True)


class PersistentStore(MemoryStore):
    """In-memory cache + durable AppDB (SQLite default / Postgres optional)."""

    def __init__(self, db) -> None:
        super().__init__()
        self._db = db
        self.backend = db.backend
        self._hydrate()

    def _hydrate(self) -> None:
        for row in self._db.load_sessions():
            self.sessions[row["session_id"]] = SessionRecord(
                session_id=row["session_id"],
                canary=row["canary"],
                nonce=row["nonce"],
                ingress=row["ingress"],
                created_at=row["created_at"],
                meta=row["meta"] or {},
            )
        for row in self._db.load_events():
            self.events.append(
                EventRecord(
                    event_id=row["event_id"],
                    session_id=row["session_id"],
                    ts=row["ts"],
                    ingress=row["ingress"],
                    type=row["type"],
                    raw=row["raw"] or {},
                )
            )
        for row in self._db.load_audits():
            self.audits.append(
                AuditEntry(
                    id=row["id"],
                    ts=row["ts"],
                    action=row["action"],
                    actor=row["actor"],
                    detail=row["detail"] or {},
                )
            )

    def put_session(self, record: SessionRecord) -> None:
        super().put_session(record)
        self._db.upsert_session(
            {
                "session_id": record.session_id,
                "canary": record.canary,
                "nonce": record.nonce,
                "ingress": record.ingress,
                "created_at": record.created_at,
                "meta": record.meta,
            }
        )

    def update_session_meta(self, session_id: str, patch: dict[str, Any]) -> SessionRecord | None:
        sess = super().update_session_meta(session_id, patch)
        if sess:
            self._db.upsert_session(
                {
                    "session_id": sess.session_id,
                    "canary": sess.canary,
                    "nonce": sess.nonce,
                    "ingress": sess.ingress,
                    "created_at": sess.created_at,
                    "meta": sess.meta,
                }
            )
        return sess

    def append_event(self, record: EventRecord) -> None:
        super().append_event(record)
        self._db.insert_event(
            {
                "event_id": record.event_id,
                "session_id": record.session_id,
                "ts": record.ts,
                "ingress": record.ingress,
                "type": record.type,
                "raw": record.raw,
            }
        )

    def append_audit(self, entry: AuditEntry) -> None:
        super().append_audit(entry)
        self._db.insert_audit(
            {
                "id": entry.id,
                "ts": entry.ts,
                "action": entry.action,
                "actor": entry.actor,
                "detail": entry.detail,
            }
        )


class StoreProxy:
    def __init__(self) -> None:
        self._impl: MemoryStore = MemoryStore()

    def use(self, impl: MemoryStore) -> None:
        self._impl = impl

    def __getattr__(self, name: str) -> Any:
        return getattr(self._impl, name)


store = StoreProxy()

"""Store factory: always durable (SQLite default, Postgres when DATABASE_URL set)."""

from __future__ import annotations

from oriole_core.persist import get_db, reset_db
from oriole_core.store import PersistentStore


def build_store() -> PersistentStore:
    reset_db()
    return PersistentStore(get_db())

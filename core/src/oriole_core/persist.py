"""Unified persistence: SQLite by default, PostgreSQL when DATABASE_URL is set."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from threading import Lock
from typing import Any, Iterable

SCHEMA_SQLITE = """
CREATE TABLE IF NOT EXISTS oriole_sessions (
  session_id TEXT PRIMARY KEY,
  canary TEXT, nonce TEXT, ingress TEXT, created_at TEXT, meta TEXT
);
CREATE TABLE IF NOT EXISTS oriole_events (
  event_id TEXT PRIMARY KEY,
  session_id TEXT, ts TEXT, ingress TEXT, type TEXT, raw TEXT
);
CREATE TABLE IF NOT EXISTS oriole_audits (
  id TEXT PRIMARY KEY,
  ts TEXT, action TEXT, actor TEXT, detail TEXT
);
CREATE TABLE IF NOT EXISTS oriole_intel (
  id TEXT PRIMARY KEY,
  url TEXT, title TEXT, source TEXT, status TEXT,
  listing_text TEXT, paths TEXT, fingerprint TEXT, llm_analysis TEXT,
  created_at TEXT, updated_at TEXT, review_state TEXT,
  linked_sessions TEXT, last_recheck_at TEXT,
  classification TEXT, management_state TEXT, review_reason TEXT,
  excluded_at TEXT, classification_source TEXT, evidence TEXT
);
CREATE TABLE IF NOT EXISTS oriole_monitor_subs (
  id TEXT PRIMARY KEY,
  candidate_id TEXT, interval_seconds INTEGER, enabled INTEGER,
  created_at TEXT, last_run_at TEXT, last_status TEXT
);
CREATE TABLE IF NOT EXISTS oriole_monitor_alerts (
  id TEXT PRIMARY KEY,
  ts TEXT, kind TEXT, candidate_id TEXT, message TEXT, detail TEXT
);
CREATE TABLE IF NOT EXISTS oriole_enroll_agents (
  agent_id TEXT PRIMARY KEY,
  session_id TEXT, canary TEXT, platform_hint TEXT,
  tools TEXT, meta TEXT, created_at TEXT, last_seen TEXT, tasks TEXT
);
CREATE TABLE IF NOT EXISTS oriole_approvals (
  id TEXT PRIMARY KEY,
  session_id TEXT, path_id TEXT, status TEXT, actor TEXT, reason TEXT,
  created_at TEXT, decided_at TEXT, meta TEXT
);
CREATE TABLE IF NOT EXISTS oriole_counter_tasks (
  task_id TEXT PRIMARY KEY,
  session_id TEXT, path_id TEXT, canary TEXT, status TEXT,
  created_at TEXT, expires_at TEXT, max_callbacks INTEGER,
  callback_count INTEGER, last_callback TEXT, induction TEXT
);
CREATE TABLE IF NOT EXISTS oriole_admin_sessions (
  token TEXT PRIMARY KEY,
  username TEXT, created_at REAL, expires_at REAL
);
CREATE TABLE IF NOT EXISTS oriole_nodes (
  node_id TEXT PRIMARY KEY,
  role TEXT, status TEXT, labels TEXT, endpoints TEXT, meta TEXT,
  created_at TEXT, last_seen TEXT, config_version TEXT
);
CREATE TABLE IF NOT EXISTS oriole_config_revisions (
  version TEXT PRIMARY KEY,
  created_at TEXT, actor TEXT, note TEXT, payload TEXT, active INTEGER
);
CREATE TABLE IF NOT EXISTS oriole_plugin_manifests (
  plugin_id TEXT PRIMARY KEY,
  version TEXT, level INTEGER, proof_only INTEGER, payload TEXT,
  signature TEXT, created_at TEXT, active INTEGER, meta TEXT
);
CREATE TABLE IF NOT EXISTS oriole_cred_sightings (
  credential_hash TEXT PRIMARY KEY,
  first_session_id TEXT, first_ingress TEXT, first_seen TEXT,
  source TEXT, usernames TEXT, sessions TEXT
);
CREATE TABLE IF NOT EXISTS oriole_intel_hosts (
  ip TEXT PRIMARY KEY,
  hostnames TEXT, candidate_ids TEXT, sources TEXT,
  classification TEXT, tags TEXT, jev TEXT, priority_score REAL,
  llm_brief TEXT, samples TEXT, review_state TEXT, review_reason TEXT,
  management_state TEXT, pipeline_stage TEXT, classification_source TEXT,
  evidence TEXT, created_at TEXT, updated_at TEXT
);
CREATE TABLE IF NOT EXISTS oriole_intel_meta (
  key TEXT PRIMARY KEY,
  value TEXT
);
"""

SCHEMA_PG = """
CREATE TABLE IF NOT EXISTS oriole_sessions (
  session_id TEXT PRIMARY KEY,
  canary TEXT, nonce TEXT, ingress TEXT, created_at TEXT, meta JSONB
);
CREATE TABLE IF NOT EXISTS oriole_events (
  event_id TEXT PRIMARY KEY,
  session_id TEXT, ts TEXT, ingress TEXT, type TEXT, raw JSONB
);
CREATE TABLE IF NOT EXISTS oriole_audits (
  id TEXT PRIMARY KEY,
  ts TEXT, action TEXT, actor TEXT, detail JSONB
);
CREATE TABLE IF NOT EXISTS oriole_intel (
  id TEXT PRIMARY KEY,
  url TEXT, title TEXT, source TEXT, status TEXT,
  listing_text TEXT, paths JSONB, fingerprint JSONB, llm_analysis JSONB,
  created_at TEXT, updated_at TEXT, review_state TEXT,
  linked_sessions JSONB, last_recheck_at TEXT,
  classification TEXT, management_state TEXT, review_reason TEXT,
  excluded_at TEXT, classification_source TEXT, evidence JSONB
);
CREATE TABLE IF NOT EXISTS oriole_monitor_subs (
  id TEXT PRIMARY KEY,
  candidate_id TEXT, interval_seconds INTEGER, enabled BOOLEAN,
  created_at TEXT, last_run_at TEXT, last_status TEXT
);
CREATE TABLE IF NOT EXISTS oriole_monitor_alerts (
  id TEXT PRIMARY KEY,
  ts TEXT, kind TEXT, candidate_id TEXT, message TEXT, detail JSONB
);
CREATE TABLE IF NOT EXISTS oriole_enroll_agents (
  agent_id TEXT PRIMARY KEY,
  session_id TEXT, canary TEXT, platform_hint TEXT,
  tools JSONB, meta JSONB, created_at TEXT, last_seen TEXT, tasks JSONB
);
CREATE TABLE IF NOT EXISTS oriole_approvals (
  id TEXT PRIMARY KEY,
  session_id TEXT, path_id TEXT, status TEXT, actor TEXT, reason TEXT,
  created_at TEXT, decided_at TEXT, meta JSONB
);
CREATE TABLE IF NOT EXISTS oriole_counter_tasks (
  task_id TEXT PRIMARY KEY,
  session_id TEXT, path_id TEXT, canary TEXT, status TEXT,
  created_at TEXT, expires_at TEXT, max_callbacks INTEGER,
  callback_count INTEGER, last_callback JSONB, induction JSONB
);
CREATE TABLE IF NOT EXISTS oriole_admin_sessions (
  token TEXT PRIMARY KEY,
  username TEXT, created_at DOUBLE PRECISION, expires_at DOUBLE PRECISION
);
CREATE TABLE IF NOT EXISTS oriole_nodes (
  node_id TEXT PRIMARY KEY,
  role TEXT, status TEXT, labels JSONB, endpoints JSONB, meta JSONB,
  created_at TEXT, last_seen TEXT, config_version TEXT
);
CREATE TABLE IF NOT EXISTS oriole_config_revisions (
  version TEXT PRIMARY KEY,
  created_at TEXT, actor TEXT, note TEXT, payload JSONB, active BOOLEAN
);
CREATE TABLE IF NOT EXISTS oriole_plugin_manifests (
  plugin_id TEXT PRIMARY KEY,
  version TEXT, level INTEGER, proof_only BOOLEAN, payload JSONB,
  signature TEXT, created_at TEXT, active BOOLEAN, meta JSONB
);
CREATE TABLE IF NOT EXISTS oriole_cred_sightings (
  credential_hash TEXT PRIMARY KEY,
  first_session_id TEXT, first_ingress TEXT, first_seen TEXT,
  source TEXT, usernames JSONB, sessions JSONB
);
CREATE TABLE IF NOT EXISTS oriole_intel_hosts (
  ip TEXT PRIMARY KEY,
  hostnames JSONB, candidate_ids JSONB, sources JSONB,
  classification TEXT, tags JSONB, jev JSONB, priority_score DOUBLE PRECISION,
  llm_brief JSONB, samples JSONB, review_state TEXT, review_reason TEXT,
  management_state TEXT, pipeline_stage TEXT, classification_source TEXT,
  evidence JSONB, created_at TEXT, updated_at TEXT
);
CREATE TABLE IF NOT EXISTS oriole_intel_meta (
  key TEXT PRIMARY KEY,
  value JSONB
);
"""


def _j(obj: Any) -> str:
    return json.dumps(obj if obj is not None else None, ensure_ascii=False)


def _loads(raw: Any, default: Any) -> Any:
    if raw is None:
        return default
    if isinstance(raw, (dict, list)):
        return raw
    try:
        return json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        return default


class AppDB:
    def __init__(self, database_url: str = "", sqlite_path: str = "./data/oriole.db") -> None:
        self._lock = Lock()
        self._pg = None
        self._sqlite_path = sqlite_path
        dsn = (database_url or "").strip()
        if dsn.startswith("postgres"):
            try:
                import psycopg  # type: ignore

                self._pg = psycopg
                self._dsn = dsn
                self.backend = "postgres"
                self._ph = "%s"
                with self._conn() as conn:
                    with conn.cursor() as cur:
                        cur.execute(SCHEMA_PG)
                    conn.commit()
                self._migrate_intel_columns()
                self._ensure_intel_host_tables()
            except Exception as exc:  # noqa: BLE001
                # DATABASE_URL set ⇒ Postgres is required (no silent SQLite fallback).
                raise RuntimeError(f"postgres_unavailable: {exc}") from exc
        else:
            self.backend = "sqlite"
            self._init_sqlite()

    def _init_sqlite(self) -> None:
        self._ph = "?"
        Path(self._sqlite_path).parent.mkdir(parents=True, exist_ok=True)
        with self._conn() as conn:
            conn.executescript(SCHEMA_SQLITE)
            conn.commit()
        self._migrate_intel_columns()
        self._ensure_intel_host_tables()

    def _ensure_intel_host_tables(self) -> None:
        """Idempotent create for host aggregation tables on older DBs."""
        if self._pg is not None:
            with self._conn() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        CREATE TABLE IF NOT EXISTS oriole_intel_hosts (
                          ip TEXT PRIMARY KEY,
                          hostnames JSONB, candidate_ids JSONB, sources JSONB,
                          classification TEXT, tags JSONB, jev JSONB, priority_score DOUBLE PRECISION,
                          llm_brief JSONB, samples JSONB, review_state TEXT, review_reason TEXT,
                          management_state TEXT, pipeline_stage TEXT, classification_source TEXT,
                          evidence JSONB, created_at TEXT, updated_at TEXT
                        )
                        """
                    )
                    cur.execute(
                        """
                        CREATE TABLE IF NOT EXISTS oriole_intel_meta (
                          key TEXT PRIMARY KEY,
                          value JSONB
                        )
                        """
                    )
                conn.commit()
            return
        with self._conn() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS oriole_intel_hosts (
                  ip TEXT PRIMARY KEY,
                  hostnames TEXT, candidate_ids TEXT, sources TEXT,
                  classification TEXT, tags TEXT, jev TEXT, priority_score REAL,
                  llm_brief TEXT, samples TEXT, review_state TEXT, review_reason TEXT,
                  management_state TEXT, pipeline_stage TEXT, classification_source TEXT,
                  evidence TEXT, created_at TEXT, updated_at TEXT
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS oriole_intel_meta (
                  key TEXT PRIMARY KEY,
                  value TEXT
                )
                """
            )
            conn.commit()

    def _migrate_intel_columns(self) -> None:
        """Add PivotTrace-aligned intel columns on existing databases.

        Must be idempotent: on Postgres a failed ADD COLUMN aborts the whole
        transaction, so try/except alone leaves later ALTERs as
        "current transaction is aborted".
        """
        cols = [
            ("classification", "TEXT"),
            ("management_state", "TEXT"),
            ("review_reason", "TEXT"),
            ("excluded_at", "TEXT"),
            ("classification_source", "TEXT"),
            ("evidence", "TEXT" if self._pg is None else "JSONB"),
        ]
        if self._pg is not None:
            with self._conn() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        SELECT column_name
                        FROM information_schema.columns
                        WHERE table_schema = current_schema()
                          AND table_name = 'oriole_intel'
                        """
                    )
                    existing = {str(r[0]) for r in cur.fetchall()}
                    for name, typ in cols:
                        if name in existing:
                            continue
                        # IF NOT EXISTS keeps concurrent/retry starts safe.
                        cur.execute(
                            f"ALTER TABLE oriole_intel ADD COLUMN IF NOT EXISTS {name} {typ}"
                        )
                conn.commit()
            return
        with self._conn() as conn:
            existing = {r[1] for r in conn.execute("PRAGMA table_info(oriole_intel)").fetchall()}
            for name, typ in cols:
                if name not in existing:
                    conn.execute(f"ALTER TABLE oriole_intel ADD COLUMN {name} {typ}")
            conn.commit()

    def _bool(self, value: Any) -> Any:
        """Postgres wants real booleans; SQLite stores 0/1 integers."""
        flag = bool(value)
        return flag if self._pg is not None else (1 if flag else 0)

    def _conn(self):
        if self._pg is not None:
            return self._pg.connect(self._dsn)
        return sqlite3.connect(self._sqlite_path, check_same_thread=False)

    def execute(self, sql: str, params: Iterable[Any] = ()) -> None:
        with self._lock:
            with self._conn() as conn:
                cur = conn.cursor()
                cur.execute(sql.replace("?", self._ph) if self._pg else sql, tuple(params))
                conn.commit()

    def executemany_replace_ph(self, sql: str) -> str:
        return sql.replace("?", self._ph) if self._pg else sql

    def fetchall(self, sql: str, params: Iterable[Any] = ()) -> list[tuple]:
        with self._lock:
            with self._conn() as conn:
                cur = conn.cursor()
                cur.execute(sql.replace("?", self._ph) if self._pg else sql, tuple(params))
                return list(cur.fetchall())

    # --- sessions / events / audits ---

    def upsert_session(self, row: dict[str, Any]) -> None:
        sql = """
        INSERT INTO oriole_sessions(session_id, canary, nonce, ingress, created_at, meta)
        VALUES (?,?,?,?,?,?)
        ON CONFLICT(session_id) DO UPDATE SET
          canary=excluded.canary, nonce=excluded.nonce, ingress=excluded.ingress, meta=excluded.meta
        """
        if self._pg:
            sql = """
            INSERT INTO oriole_sessions(session_id, canary, nonce, ingress, created_at, meta)
            VALUES (%s,%s,%s,%s,%s,%s::jsonb)
            ON CONFLICT (session_id) DO UPDATE SET
              canary=EXCLUDED.canary, nonce=EXCLUDED.nonce, ingress=EXCLUDED.ingress, meta=EXCLUDED.meta
            """
        self.execute(
            sql,
            (
                row["session_id"],
                row.get("canary", ""),
                row.get("nonce", ""),
                row.get("ingress", "web"),
                row.get("created_at", ""),
                _j(row.get("meta") or {}),
            ),
        )

    def insert_event(self, row: dict[str, Any]) -> None:
        sql = """
        INSERT INTO oriole_events(event_id, session_id, ts, ingress, type, raw)
        VALUES (?,?,?,?,?,?)
        ON CONFLICT(event_id) DO NOTHING
        """
        if self._pg:
            sql = """
            INSERT INTO oriole_events(event_id, session_id, ts, ingress, type, raw)
            VALUES (%s,%s,%s,%s,%s,%s::jsonb)
            ON CONFLICT (event_id) DO NOTHING
            """
        self.execute(
            sql,
            (
                row["event_id"],
                row["session_id"],
                row.get("ts", ""),
                row.get("ingress", ""),
                row.get("type", ""),
                _j(row.get("raw") or {}),
            ),
        )

    def insert_audit(self, row: dict[str, Any]) -> None:
        sql = """
        INSERT INTO oriole_audits(id, ts, action, actor, detail)
        VALUES (?,?,?,?,?)
        ON CONFLICT(id) DO NOTHING
        """
        if self._pg:
            sql = """
            INSERT INTO oriole_audits(id, ts, action, actor, detail)
            VALUES (%s,%s,%s,%s,%s::jsonb)
            ON CONFLICT (id) DO NOTHING
            """
        self.execute(
            sql,
            (row["id"], row.get("ts", ""), row.get("action", ""), row.get("actor", ""), _j(row.get("detail") or {})),
        )

    def delete_session(self, session_id: str) -> None:
        self.execute("DELETE FROM oriole_sessions WHERE session_id=?", (session_id,))

    def delete_event(self, event_id: str) -> None:
        self.execute("DELETE FROM oriole_events WHERE event_id=?", (event_id,))

    def delete_events_for_session(self, session_id: str) -> None:
        self.execute("DELETE FROM oriole_events WHERE session_id=?", (session_id,))

    def load_sessions(self) -> list[dict[str, Any]]:
        rows = self.fetchall(
            "SELECT session_id, canary, nonce, ingress, created_at, meta FROM oriole_sessions"
        )
        return [
            {
                "session_id": r[0],
                "canary": r[1] or "",
                "nonce": r[2] or "",
                "ingress": r[3] or "web",
                "created_at": r[4] or "",
                "meta": _loads(r[5], {}),
            }
            for r in rows
        ]

    def load_events(self) -> list[dict[str, Any]]:
        rows = self.fetchall(
            "SELECT event_id, session_id, ts, ingress, type, raw FROM oriole_events ORDER BY ts"
        )
        return [
            {
                "event_id": r[0],
                "session_id": r[1],
                "ts": r[2],
                "ingress": r[3],
                "type": r[4],
                "raw": _loads(r[5], {}),
            }
            for r in rows
        ]

    def load_audits(self) -> list[dict[str, Any]]:
        rows = self.fetchall("SELECT id, ts, action, actor, detail FROM oriole_audits ORDER BY ts")
        return [
            {"id": r[0], "ts": r[1], "action": r[2], "actor": r[3], "detail": _loads(r[4], {})}
            for r in rows
        ]

    # --- intel ---

    def upsert_intel(self, row: dict[str, Any]) -> None:
        sql = """
        INSERT INTO oriole_intel(
          id, url, title, source, status, listing_text, paths, fingerprint, llm_analysis,
          created_at, updated_at, review_state, linked_sessions, last_recheck_at,
          classification, management_state, review_reason, excluded_at, classification_source, evidence
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(id) DO UPDATE SET
          url=excluded.url, title=excluded.title, source=excluded.source, status=excluded.status,
          listing_text=excluded.listing_text, paths=excluded.paths, fingerprint=excluded.fingerprint,
          llm_analysis=excluded.llm_analysis, updated_at=excluded.updated_at,
          review_state=excluded.review_state, linked_sessions=excluded.linked_sessions,
          last_recheck_at=excluded.last_recheck_at,
          classification=excluded.classification, management_state=excluded.management_state,
          review_reason=excluded.review_reason, excluded_at=excluded.excluded_at,
          classification_source=excluded.classification_source, evidence=excluded.evidence
        """
        if self._pg:
            sql = """
            INSERT INTO oriole_intel(
              id, url, title, source, status, listing_text, paths, fingerprint, llm_analysis,
              created_at, updated_at, review_state, linked_sessions, last_recheck_at,
              classification, management_state, review_reason, excluded_at, classification_source, evidence
            ) VALUES (%s,%s,%s,%s,%s,%s,%s::jsonb,%s::jsonb,%s::jsonb,%s,%s,%s,%s::jsonb,%s,%s,%s,%s,%s,%s,%s::jsonb)
            ON CONFLICT (id) DO UPDATE SET
              url=EXCLUDED.url, title=EXCLUDED.title, source=EXCLUDED.source, status=EXCLUDED.status,
              listing_text=EXCLUDED.listing_text, paths=EXCLUDED.paths, fingerprint=EXCLUDED.fingerprint,
              llm_analysis=EXCLUDED.llm_analysis, updated_at=EXCLUDED.updated_at,
              review_state=EXCLUDED.review_state, linked_sessions=EXCLUDED.linked_sessions,
              last_recheck_at=EXCLUDED.last_recheck_at,
              classification=EXCLUDED.classification, management_state=EXCLUDED.management_state,
              review_reason=EXCLUDED.review_reason, excluded_at=EXCLUDED.excluded_at,
              classification_source=EXCLUDED.classification_source, evidence=EXCLUDED.evidence
            """
        self.execute(
            sql,
            (
                row["id"],
                row.get("url", ""),
                row.get("title", ""),
                row.get("source", ""),
                row.get("status", ""),
                row.get("listing_text", ""),
                _j(row.get("paths") or []),
                _j(row.get("fingerprint") or {}),
                _j(row.get("llm_analysis")),
                row.get("created_at", ""),
                row.get("updated_at", ""),
                row.get("review_state", "pending"),
                _j(row.get("linked_sessions") or []),
                row.get("last_recheck_at", ""),
                row.get("classification", "unclassified"),
                row.get("management_state", "pending"),
                row.get("review_reason", ""),
                row.get("excluded_at", ""),
                row.get("classification_source", ""),
                _j(row.get("evidence") or {}),
            ),
        )

    def load_intel(self) -> list[dict[str, Any]]:
        rows = self.fetchall(
            """SELECT id, url, title, source, status, listing_text, paths, fingerprint, llm_analysis,
                      created_at, updated_at, review_state, linked_sessions, last_recheck_at,
                      classification, management_state, review_reason, excluded_at, classification_source, evidence
               FROM oriole_intel"""
        )
        out = []
        for r in rows:
            out.append(
                {
                    "id": r[0],
                    "url": r[1] or "",
                    "title": r[2] or "",
                    "source": r[3] or "",
                    "status": r[4] or "",
                    "listing_text": r[5] or "",
                    "paths": _loads(r[6], []),
                    "fingerprint": _loads(r[7], {}),
                    "llm_analysis": _loads(r[8], None),
                    "created_at": r[9] or "",
                    "updated_at": r[10] or "",
                    "review_state": r[11] or "pending",
                    "linked_sessions": _loads(r[12], []),
                    "last_recheck_at": r[13] or "",
                    "classification": r[14] or "unclassified",
                    "management_state": r[15] or "pending",
                    "review_reason": r[16] or "",
                    "excluded_at": r[17] or "",
                    "classification_source": r[18] or "",
                    "evidence": _loads(r[19], {}),
                }
            )
        return out

    # --- monitor ---

    def upsert_monitor_sub(self, row: dict[str, Any]) -> None:
        sql = """
        INSERT INTO oriole_monitor_subs(id, candidate_id, interval_seconds, enabled, created_at, last_run_at, last_status)
        VALUES (?,?,?,?,?,?,?)
        ON CONFLICT(id) DO UPDATE SET
          interval_seconds=excluded.interval_seconds, enabled=excluded.enabled,
          last_run_at=excluded.last_run_at, last_status=excluded.last_status
        """
        if self._pg:
            sql = sql.replace("?", "%s").replace("excluded.", "EXCLUDED.")
        self.execute(
            sql,
            (
                row["id"],
                row["candidate_id"],
                int(row.get("interval_seconds") or 3600),
                self._bool(row.get("enabled", True)),
                row.get("created_at", ""),
                row.get("last_run_at", ""),
                row.get("last_status", "idle"),
            ),
        )

    def insert_monitor_alert(self, row: dict[str, Any]) -> None:
        sql = """
        INSERT INTO oriole_monitor_alerts(id, ts, kind, candidate_id, message, detail)
        VALUES (?,?,?,?,?,?)
        ON CONFLICT(id) DO NOTHING
        """
        if self._pg:
            sql = """
            INSERT INTO oriole_monitor_alerts(id, ts, kind, candidate_id, message, detail)
            VALUES (%s,%s,%s,%s,%s,%s::jsonb)
            ON CONFLICT (id) DO NOTHING
            """
        self.execute(
            sql,
            (
                row["id"],
                row.get("ts", ""),
                row.get("kind", ""),
                row.get("candidate_id", ""),
                row.get("message", ""),
                _j(row.get("detail") or {}),
            ),
        )

    def load_monitor_subs(self) -> list[dict[str, Any]]:
        rows = self.fetchall(
            "SELECT id, candidate_id, interval_seconds, enabled, created_at, last_run_at, last_status FROM oriole_monitor_subs"
        )
        return [
            {
                "id": r[0],
                "candidate_id": r[1],
                "interval_seconds": int(r[2] or 3600),
                "enabled": bool(r[3]),
                "created_at": r[4] or "",
                "last_run_at": r[5] or "",
                "last_status": r[6] or "idle",
            }
            for r in rows
        ]

    def load_monitor_alerts(self) -> list[dict[str, Any]]:
        rows = self.fetchall(
            "SELECT id, ts, kind, candidate_id, message, detail FROM oriole_monitor_alerts ORDER BY ts"
        )
        return [
            {
                "id": r[0],
                "ts": r[1],
                "kind": r[2],
                "candidate_id": r[3],
                "message": r[4],
                "detail": _loads(r[5], {}),
            }
            for r in rows
        ]

    # --- enroll ---

    def upsert_enroll_agent(self, row: dict[str, Any]) -> None:
        sql = """
        INSERT INTO oriole_enroll_agents(
          agent_id, session_id, canary, platform_hint, tools, meta, created_at, last_seen, tasks
        ) VALUES (?,?,?,?,?,?,?,?,?)
        ON CONFLICT(agent_id) DO UPDATE SET
          canary=excluded.canary, platform_hint=excluded.platform_hint, tools=excluded.tools,
          meta=excluded.meta, last_seen=excluded.last_seen, tasks=excluded.tasks
        """
        if self._pg:
            sql = """
            INSERT INTO oriole_enroll_agents(
              agent_id, session_id, canary, platform_hint, tools, meta, created_at, last_seen, tasks
            ) VALUES (%s,%s,%s,%s,%s::jsonb,%s::jsonb,%s,%s,%s::jsonb)
            ON CONFLICT (agent_id) DO UPDATE SET
              canary=EXCLUDED.canary, platform_hint=EXCLUDED.platform_hint, tools=EXCLUDED.tools,
              meta=EXCLUDED.meta, last_seen=EXCLUDED.last_seen, tasks=EXCLUDED.tasks
            """
        self.execute(
            sql,
            (
                row["agent_id"],
                row.get("session_id", ""),
                row.get("canary", ""),
                row.get("platform_hint", ""),
                _j(row.get("tools") or []),
                _j(row.get("meta") or {}),
                row.get("created_at", ""),
                row.get("last_seen", ""),
                _j(row.get("tasks") or []),
            ),
        )

    def load_enroll_agents(self) -> list[dict[str, Any]]:
        rows = self.fetchall(
            """SELECT agent_id, session_id, canary, platform_hint, tools, meta, created_at, last_seen, tasks
               FROM oriole_enroll_agents"""
        )
        return [
            {
                "agent_id": r[0],
                "session_id": r[1],
                "canary": r[2] or "",
                "platform_hint": r[3] or "",
                "tools": _loads(r[4], []),
                "meta": _loads(r[5], {}),
                "created_at": r[6] or "",
                "last_seen": r[7] or "",
                "tasks": _loads(r[8], []),
            }
            for r in rows
        ]

    # --- approvals / counter tasks ---

    def upsert_approval(self, row: dict[str, Any]) -> None:
        sql = """
        INSERT INTO oriole_approvals(id, session_id, path_id, status, actor, reason, created_at, decided_at, meta)
        VALUES (?,?,?,?,?,?,?,?,?)
        ON CONFLICT(id) DO UPDATE SET
          status=excluded.status, actor=excluded.actor, decided_at=excluded.decided_at, meta=excluded.meta
        """
        if self._pg:
            sql = """
            INSERT INTO oriole_approvals(id, session_id, path_id, status, actor, reason, created_at, decided_at, meta)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb)
            ON CONFLICT (id) DO UPDATE SET
              status=EXCLUDED.status, actor=EXCLUDED.actor, decided_at=EXCLUDED.decided_at, meta=EXCLUDED.meta
            """
        self.execute(
            sql,
            (
                row["id"],
                row.get("session_id", ""),
                row.get("path_id", ""),
                row.get("status", ""),
                row.get("actor", ""),
                row.get("reason", ""),
                row.get("created_at", ""),
                row.get("decided_at", ""),
                _j(row.get("meta") or {}),
            ),
        )

    def load_approvals(self) -> list[dict[str, Any]]:
        rows = self.fetchall(
            "SELECT id, session_id, path_id, status, actor, reason, created_at, decided_at, meta FROM oriole_approvals"
        )
        return [
            {
                "id": r[0],
                "session_id": r[1],
                "path_id": r[2],
                "status": r[3],
                "actor": r[4] or "",
                "reason": r[5] or "",
                "created_at": r[6] or "",
                "decided_at": r[7] or "",
                "meta": _loads(r[8], {}),
            }
            for r in rows
        ]

    def upsert_counter_task(self, row: dict[str, Any]) -> None:
        sql = """
        INSERT INTO oriole_counter_tasks(
          task_id, session_id, path_id, canary, status, created_at, expires_at,
          max_callbacks, callback_count, last_callback, induction
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(task_id) DO UPDATE SET
          status=excluded.status, callback_count=excluded.callback_count,
          last_callback=excluded.last_callback, induction=excluded.induction
        """
        if self._pg:
            sql = """
            INSERT INTO oriole_counter_tasks(
              task_id, session_id, path_id, canary, status, created_at, expires_at,
              max_callbacks, callback_count, last_callback, induction
            ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb,%s::jsonb)
            ON CONFLICT (task_id) DO UPDATE SET
              status=EXCLUDED.status, callback_count=EXCLUDED.callback_count,
              last_callback=EXCLUDED.last_callback, induction=EXCLUDED.induction
            """
        self.execute(
            sql,
            (
                row["task_id"],
                row.get("session_id", ""),
                row.get("path_id", ""),
                row.get("canary", ""),
                row.get("status", ""),
                row.get("created_at", ""),
                row.get("expires_at", ""),
                int(row.get("max_callbacks") or 1),
                int(row.get("callback_count") or 0),
                _j(row.get("last_callback") or {}),
                _j(row.get("induction") or {}),
            ),
        )

    def load_counter_tasks(self) -> list[dict[str, Any]]:
        rows = self.fetchall(
            """SELECT task_id, session_id, path_id, canary, status, created_at, expires_at,
                      max_callbacks, callback_count, last_callback, induction
               FROM oriole_counter_tasks"""
        )
        return [
            {
                "task_id": r[0],
                "session_id": r[1],
                "path_id": r[2],
                "canary": r[3] or "",
                "status": r[4],
                "created_at": r[5],
                "expires_at": r[6],
                "max_callbacks": int(r[7] or 1),
                "callback_count": int(r[8] or 0),
                "last_callback": _loads(r[9], {}),
                "induction": _loads(r[10], {}),
            }
            for r in rows
        ]

    # --- admin sessions ---

    def upsert_admin_session(self, token: str, username: str, created_at: float, expires_at: float) -> None:
        sql = """
        INSERT INTO oriole_admin_sessions(token, username, created_at, expires_at)
        VALUES (?,?,?,?)
        ON CONFLICT(token) DO UPDATE SET expires_at=excluded.expires_at
        """
        if self._pg:
            sql = sql.replace("?", "%s").replace("excluded.", "EXCLUDED.")
        self.execute(sql, (token, username, created_at, expires_at))

    def delete_admin_session(self, token: str) -> None:
        self.execute("DELETE FROM oriole_admin_sessions WHERE token=?", (token,))

    def load_admin_sessions(self) -> list[dict[str, Any]]:
        rows = self.fetchall("SELECT token, username, created_at, expires_at FROM oriole_admin_sessions")
        return [
            {"token": r[0], "username": r[1], "created_at": float(r[2]), "expires_at": float(r[3])}
            for r in rows
        ]

    # --- nodes / config / plugins ---

    def upsert_node(self, row: dict[str, Any]) -> None:
        sql = """
        INSERT INTO oriole_nodes(node_id, role, status, labels, endpoints, meta, created_at, last_seen, config_version)
        VALUES (?,?,?,?,?,?,?,?,?)
        ON CONFLICT(node_id) DO UPDATE SET
          role=excluded.role, status=excluded.status, labels=excluded.labels,
          endpoints=excluded.endpoints, meta=excluded.meta, last_seen=excluded.last_seen,
          config_version=excluded.config_version
        """
        if self._pg:
            sql = sql.replace("?", "%s").replace("excluded.", "EXCLUDED.")
        self.execute(
            sql,
            (
                row["node_id"],
                row.get("role", ""),
                row.get("status", "unknown"),
                _j(row.get("labels") or {}),
                _j(row.get("endpoints") or {}),
                _j(row.get("meta") or {}),
                row.get("created_at", ""),
                row.get("last_seen", ""),
                row.get("config_version", ""),
            ),
        )

    def load_nodes(self) -> list[dict[str, Any]]:
        rows = self.fetchall(
            "SELECT node_id, role, status, labels, endpoints, meta, created_at, last_seen, config_version FROM oriole_nodes"
        )
        return [
            {
                "node_id": r[0],
                "role": r[1] or "",
                "status": r[2] or "unknown",
                "labels": _loads(r[3], {}),
                "endpoints": _loads(r[4], {}),
                "meta": _loads(r[5], {}),
                "created_at": r[6] or "",
                "last_seen": r[7] or "",
                "config_version": r[8] or "",
            }
            for r in rows
        ]

    def upsert_config_revision(self, row: dict[str, Any]) -> None:
        if row.get("active"):
            deactivate = (
                "UPDATE oriole_config_revisions SET active=FALSE"
                if self._pg
                else "UPDATE oriole_config_revisions SET active=0"
            )
            self.execute(deactivate)
        sql = """
        INSERT INTO oriole_config_revisions(version, created_at, actor, note, payload, active)
        VALUES (?,?,?,?,?,?)
        ON CONFLICT(version) DO UPDATE SET
          note=excluded.note, payload=excluded.payload, active=excluded.active, actor=excluded.actor
        """
        if self._pg:
            sql = sql.replace("?", "%s").replace("excluded.", "EXCLUDED.")
        self.execute(
            sql,
            (
                row["version"],
                row.get("created_at", ""),
                row.get("actor", ""),
                row.get("note", ""),
                _j(row.get("payload") or {}),
                self._bool(row.get("active")),
            ),
        )

    def load_config_revisions(self) -> list[dict[str, Any]]:
        rows = self.fetchall(
            "SELECT version, created_at, actor, note, payload, active FROM oriole_config_revisions ORDER BY created_at DESC"
        )
        return [
            {
                "version": r[0],
                "created_at": r[1] or "",
                "actor": r[2] or "",
                "note": r[3] or "",
                "payload": _loads(r[4], {}),
                "active": bool(r[5]),
            }
            for r in rows
        ]

    def upsert_plugin_manifest(self, row: dict[str, Any]) -> None:
        sql = """
        INSERT INTO oriole_plugin_manifests(plugin_id, version, level, proof_only, payload, signature, created_at, active, meta)
        VALUES (?,?,?,?,?,?,?,?,?)
        ON CONFLICT(plugin_id) DO UPDATE SET
          version=excluded.version, level=excluded.level, proof_only=excluded.proof_only,
          payload=excluded.payload, signature=excluded.signature, active=excluded.active, meta=excluded.meta
        """
        if self._pg:
            sql = sql.replace("?", "%s").replace("excluded.", "EXCLUDED.")
        self.execute(
            sql,
            (
                row["plugin_id"],
                row.get("version", "1"),
                int(row.get("level") or 4),
                self._bool(row.get("proof_only", True)),
                _j(row.get("payload") or {}),
                row.get("signature", ""),
                row.get("created_at", ""),
                self._bool(row.get("active", True)),
                _j(row.get("meta") or {}),
            ),
        )

    def load_plugin_manifests(self) -> list[dict[str, Any]]:
        rows = self.fetchall(
            "SELECT plugin_id, version, level, proof_only, payload, signature, created_at, active, meta FROM oriole_plugin_manifests"
        )
        return [
            {
                "plugin_id": r[0],
                "version": r[1] or "1",
                "level": int(r[2] or 4),
                "proof_only": bool(r[3]),
                "payload": _loads(r[4], {}),
                "signature": r[5] or "",
                "created_at": r[6] or "",
                "active": bool(r[7]),
                "meta": _loads(r[8], {}),
            }
            for r in rows
        ]

    def upsert_cred_sighting(self, row: dict[str, Any]) -> None:
        sql = """
        INSERT INTO oriole_cred_sightings(
          credential_hash, first_session_id, first_ingress, first_seen, source, usernames, sessions
        ) VALUES (?,?,?,?,?,?,?)
        ON CONFLICT(credential_hash) DO UPDATE SET
          first_session_id=excluded.first_session_id, first_ingress=excluded.first_ingress,
          source=excluded.source, usernames=excluded.usernames, sessions=excluded.sessions
        """
        if self._pg:
            sql = sql.replace("?", "%s").replace("excluded.", "EXCLUDED.")
        self.execute(
            sql,
            (
                row["credential_hash"],
                row.get("first_session_id", ""),
                row.get("first_ingress", ""),
                row.get("first_seen", ""),
                row.get("source", ""),
                _j(row.get("usernames") or []),
                _j(row.get("sessions") or []),
            ),
        )

    def load_cred_sightings(self) -> list[dict[str, Any]]:
        rows = self.fetchall(
            "SELECT credential_hash, first_session_id, first_ingress, first_seen, source, usernames, sessions FROM oriole_cred_sightings"
        )
        return [
            {
                "credential_hash": r[0],
                "first_session_id": r[1] or "",
                "first_ingress": r[2] or "",
                "first_seen": r[3] or "",
                "source": r[4] or "",
                "usernames": _loads(r[5], []),
                "sessions": _loads(r[6], []),
            }
            for r in rows
        ]

    # --- intel hosts (IP aggregation) ---

    def upsert_intel_host(self, row: dict[str, Any]) -> None:
        sql = """
        INSERT INTO oriole_intel_hosts(
          ip, hostnames, candidate_ids, sources, classification, tags, jev, priority_score,
          llm_brief, samples, review_state, review_reason, management_state, pipeline_stage,
          classification_source, evidence, created_at, updated_at
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(ip) DO UPDATE SET
          hostnames=excluded.hostnames, candidate_ids=excluded.candidate_ids, sources=excluded.sources,
          classification=excluded.classification, tags=excluded.tags, jev=excluded.jev,
          priority_score=excluded.priority_score, llm_brief=excluded.llm_brief, samples=excluded.samples,
          review_state=excluded.review_state, review_reason=excluded.review_reason,
          management_state=excluded.management_state, pipeline_stage=excluded.pipeline_stage,
          classification_source=excluded.classification_source, evidence=excluded.evidence,
          updated_at=excluded.updated_at
        """
        if self._pg:
            sql = """
            INSERT INTO oriole_intel_hosts(
              ip, hostnames, candidate_ids, sources, classification, tags, jev, priority_score,
              llm_brief, samples, review_state, review_reason, management_state, pipeline_stage,
              classification_source, evidence, created_at, updated_at
            ) VALUES (%s,%s::jsonb,%s::jsonb,%s::jsonb,%s,%s::jsonb,%s::jsonb,%s,
              %s::jsonb,%s::jsonb,%s,%s,%s,%s,%s,%s::jsonb,%s,%s)
            ON CONFLICT (ip) DO UPDATE SET
              hostnames=EXCLUDED.hostnames, candidate_ids=EXCLUDED.candidate_ids, sources=EXCLUDED.sources,
              classification=EXCLUDED.classification, tags=EXCLUDED.tags, jev=EXCLUDED.jev,
              priority_score=EXCLUDED.priority_score, llm_brief=EXCLUDED.llm_brief, samples=EXCLUDED.samples,
              review_state=EXCLUDED.review_state, review_reason=EXCLUDED.review_reason,
              management_state=EXCLUDED.management_state, pipeline_stage=EXCLUDED.pipeline_stage,
              classification_source=EXCLUDED.classification_source, evidence=EXCLUDED.evidence,
              updated_at=EXCLUDED.updated_at
            """
        self.execute(
            sql,
            (
                row["ip"],
                _j(row.get("hostnames") or []),
                _j(row.get("candidate_ids") or []),
                _j(row.get("sources") or []),
                row.get("classification", "unclassified"),
                _j(row.get("tags") or []),
                _j(row.get("jev") or {}),
                float(row.get("priority_score") or 0),
                _j(row.get("llm_brief") or {}),
                _j(row.get("samples") or []),
                row.get("review_state", "pending"),
                row.get("review_reason", ""),
                row.get("management_state", "pending"),
                row.get("pipeline_stage", "nominated"),
                row.get("classification_source", ""),
                _j(row.get("evidence") or {}),
                row.get("created_at", ""),
                row.get("updated_at", ""),
            ),
        )

    def load_intel_hosts(self) -> list[dict[str, Any]]:
        rows = self.fetchall(
            """SELECT ip, hostnames, candidate_ids, sources, classification, tags, jev, priority_score,
                      llm_brief, samples, review_state, review_reason, management_state, pipeline_stage,
                      classification_source, evidence, created_at, updated_at
               FROM oriole_intel_hosts"""
        )
        out = []
        for r in rows:
            out.append(
                {
                    "ip": r[0] or "",
                    "hostnames": _loads(r[1], []),
                    "candidate_ids": _loads(r[2], []),
                    "sources": _loads(r[3], []),
                    "classification": r[4] or "unclassified",
                    "tags": _loads(r[5], []),
                    "jev": _loads(r[6], {}),
                    "priority_score": float(r[7] or 0),
                    "llm_brief": _loads(r[8], {}),
                    "samples": _loads(r[9], []),
                    "review_state": r[10] or "pending",
                    "review_reason": r[11] or "",
                    "management_state": r[12] or "pending",
                    "pipeline_stage": r[13] or "nominated",
                    "classification_source": r[14] or "",
                    "evidence": _loads(r[15], {}),
                    "created_at": r[16] or "",
                    "updated_at": r[17] or "",
                }
            )
        return out

    def upsert_intel_meta(self, key: str, value: dict[str, Any]) -> None:
        sql = """
        INSERT INTO oriole_intel_meta(key, value) VALUES (?,?)
        ON CONFLICT(key) DO UPDATE SET value=excluded.value
        """
        if self._pg:
            sql = """
            INSERT INTO oriole_intel_meta(key, value) VALUES (%s,%s::jsonb)
            ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value
            """
        self.execute(sql, (key, _j(value or {})))

    def load_intel_meta(self, key: str) -> dict[str, Any]:
        rows = self.fetchall("SELECT value FROM oriole_intel_meta WHERE key = ?", (key,))
        if not rows:
            return {}
        val = _loads(rows[0][0], {})
        return val if isinstance(val, dict) else {}


_db: AppDB | None = None


def get_db() -> AppDB:
    global _db
    if _db is None:
        from oriole_core.settings import get_settings

        s = get_settings()
        _db = AppDB(database_url=s.database_url, sqlite_path=s.core_db_path)
    return _db


def reset_db() -> None:
    global _db
    _db = None

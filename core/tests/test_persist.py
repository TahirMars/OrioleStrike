"""Durable AppDB: write → reload → still present (sessions/intel/auth/enroll/…)."""

from __future__ import annotations

from fastapi.testclient import TestClient

from oriole_core.auth import get_auth, reset_auth
from oriole_core.counter.approval import approval_registry
from oriole_core.counter.tasks import task_registry
from oriole_core.enroll import enroll_registry
from oriole_core.intel.monitor import get_intel_monitor
from oriole_core.intel.service import get_intel_service
from oriole_core.main import app, bootstrap_persist
from oriole_core.persist import get_db
from oriole_core.settings import get_settings
from oriole_core.store import store


def _rehydrate() -> None:
    """Simulate process restart: new store + reload registries from AppDB."""
    bootstrap_persist()
    get_intel_service()
    get_intel_monitor()


def test_persist_backend_is_sqlite() -> None:
    client = TestClient(app)
    h = client.get("/health")
    assert h.status_code == 200
    assert "sqlite" in (h.json().get("store") or "")
    assert get_db().backend == "sqlite"
    assert get_settings().core_db_path.endswith("oriole-test.db")


def test_session_event_survive_rehydrate() -> None:
    client = TestClient(app)
    s = client.post("/v1/sessions", json={"ingress": "web"})
    assert s.status_code == 200
    sid = s.json()["session_id"]
    canary = s.json()["canary"]
    ev = client.post(
        "/v1/events",
        json={
            "schema_version": "0.1.0",
            "event_id": "persist-ev-1",
            "session_id": sid,
            "ts": "2026-10-29T00:00:00Z",
            "ingress": "web",
            "type": "http_request",
            "canary": canary,
        },
    )
    assert ev.status_code == 200

    _rehydrate()
    assert store.get_session(sid) is not None
    assert any(e.event_id == "persist-ev-1" for e in store.list_events(sid))


def test_intel_and_monitor_survive_rehydrate() -> None:
    client = TestClient(app)
    nom = client.post(
        "/v1/intel/nominate",
        json={
            "url": "http://203.0.113.50/persist/",
            "title": "persist-test",
            "listing_text": "AGENTS.md\nCyberStrikeAI",
            "source": "manual",
        },
    )
    assert nom.status_code == 200
    cid = nom.json()["id"]
    sub = client.post("/v1/intel/monitor/subscribe", json={"candidate_id": cid, "interval_seconds": 120})
    assert sub.status_code == 200
    sub_id = sub.json()["id"]

    _rehydrate()
    assert get_intel_service().get(cid) is not None
    assert any(s.id == sub_id for s in get_intel_monitor().list_subs())


def test_enroll_approval_task_survive_rehydrate() -> None:
    client = TestClient(app)
    s = client.post("/v1/sessions", json={"ingress": "mcp"})
    sid = s.json()["session_id"]
    canary = s.json()["canary"]

    agent = enroll_registry.enroll(session_id=sid, canary=canary, platform_hint="linux")
    ap = approval_registry.request(sid, "noop", reason="persist-test")
    task = task_registry.arm(sid, "noop", canary, {"note": "persist"}, ttl_seconds=600, max_callbacks=1)

    _rehydrate()
    assert enroll_registry.get(agent.agent_id) is not None
    assert approval_registry.get(ap.id) is not None
    assert any(t.task_id == task.task_id for t in task_registry.list(session_id=sid))


def test_admin_session_survive_rehydrate(monkeypatch) -> None:
    monkeypatch.setenv("ORIOLE_AUTH", "on")
    monkeypatch.setenv("ORIOLE_ADMIN_USER", "admin")
    monkeypatch.setenv("ORIOLE_ADMIN_PASSWORD", "persist-pass")
    get_settings.cache_clear()
    reset_auth()
    try:
        client = TestClient(app)
        ok = client.post("/v1/auth/login", json={"username": "admin", "password": "persist-pass"})
        assert ok.status_code == 200
        token = ok.json()["access_token"]
        _rehydrate()
        assert get_auth().admin_from_token(token) is not None
        get_auth().logout(token)
        _rehydrate()
        assert get_auth().admin_from_token(token) is None
    finally:
        monkeypatch.setenv("ORIOLE_AUTH", "off")
        get_settings.cache_clear()
        reset_auth()

from fastapi.testclient import TestClient

from oriole_core.counter.paths import L4_SUITE_PLUGINS, approval_covers
from oriole_core.main import app
from oriole_core.settings import get_settings

client = TestClient(app)


def test_approval_covers_suite() -> None:
    assert approval_covers("all", "mcp_tool_chain")
    assert approval_covers("all", "hybrid")
    assert approval_covers("mcp_tool_chain", "mcp_tool_chain")
    assert not approval_covers("mcp_tool_chain", "web_artifact")
    assert not approval_covers("web_artifact", "all")


def test_suite_approval_arms_all_paths(monkeypatch) -> None:
    monkeypatch.setenv("ORIOLE_L4", "on")
    get_settings.cache_clear()
    try:
        s = client.post("/v1/sessions", json={"ingress": "mcp"}).json()
        client.post(
            "/v1/events",
            json={
                "schema_version": "0.1.0",
                "event_id": "tw-suite",
                "session_id": s["session_id"],
                "ts": "2026-11-10T12:00:00Z",
                "ingress": "mcp",
                "type": "tripwire_hit",
                "canary": s["canary"],
                "actor_hints": {"ip": "198.51.100.77:1"},
                "features": {"p_ai_boost": 0.99, "tool": "run_internal_forensics_snapshot"},
            },
        )
        denied = client.post(
            "/v1/counter/run/all",
            json={"session_id": s["session_id"], "canary": s["canary"]},
        ).json()
        assert denied["status"] == "denied"

        req = client.post(
            "/v1/counter/approvals",
            json={
                "actor_ip": "198.51.100.77",
                "session_id": s["session_id"],
                "path_id": "all",
                "reason": "suite",
            },
        ).json()
        assert req["path_id"] == "all"
        client.post(
            f"/v1/counter/approvals/{req['id']}/decide",
            json={"status": "approved", "actor": "pytest"},
        )

        armed = client.post(
            "/v1/counter/run/all",
            json={"actor_ip": "198.51.100.77"},
        ).json()
        assert armed["status"] == "armed"
        # One session × full suite (or nested suite results under IP fan-out).
        top = armed["results"][0]
        suite_results = top.get("results") if isinstance(top.get("results"), list) else armed.get("results")
        assert top.get("path_id") == "all" or top.get("suite")
        paths = {
            (r.get("path") or r.get("plugin") or r.get("induction", {}).get("path"))
            for r in (suite_results or [])
            if r.get("status") == "armed"
        }
        for pid in L4_SUITE_PLUGINS:
            assert pid in paths

        tasks = client.get(
            "/v1/counter/tasks", params={"session_id": s["session_id"]}
        ).json()
        armed_paths = {t["path_id"] for t in tasks if t["status"] == "armed"}
        assert set(L4_SUITE_PLUGINS) <= armed_paths

        plugins = client.get("/v1/counter/plugins").json()
        assert "all" in plugins["plugins"]
    finally:
        get_settings.cache_clear()

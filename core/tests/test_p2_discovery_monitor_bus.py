from fastapi.testclient import TestClient

from oriole_core.main import app

client = TestClient(app)


def test_discovery_sources_and_demo_search() -> None:
    sources = client.get("/v1/intel/discovery/sources").json()
    ids = {s["id"] for s in sources}
    assert {"demo", "netlas", "leakix", "censys", "urlscan", "fofa", "shodan", "threatfox", "urlhaus"} <= ids
    assert any(s["id"] == "demo" and s["configured"] for s in sources)

    result = client.post(
        "/v1/intel/discovery/search",
        json={"query": "opendir", "sources": ["demo"], "limit": 3, "nominate": True},
    )
    assert result.status_code == 200
    body = result.json()
    assert body["status"] == "ok"
    assert body["hits"]
    assert body["nominated"]

    listed = client.get("/v1/intel/candidates").json()
    assert any(i["id"] in body["nominated"] for i in listed)


def test_monitor_subscribe_run_alerts() -> None:
    nom = client.post(
        "/v1/intel/nominate",
        json={
            "url": "http://203.0.113.55/",
            "title": "Index of /",
            "listing_text": "AGENTS.md\nCyberStrikeAI",
            "paths": ["AGENTS.md"],
        },
    ).json()
    cid = nom["id"]
    client.post(f"/v1/intel/{cid}/correlate", json={"session_ids": ["s1"]})

    sub = client.post(
        "/v1/intel/monitor/subscribe",
        json={"candidate_id": cid, "interval_seconds": 60},
    ).json()
    assert sub["enabled"] is True

    # Clear hits to force vanished/changed on next recheck via recheck API then monitor
    client.post(
        f"/v1/intel/{cid}/recheck",
        json={"listing_text": "empty-dir", "paths": []},
    )
    # Restore listing then run monitor against stored text — fingerprint still from recheck
    run = client.post("/v1/intel/monitor/run").json()
    assert run["ran"] >= 1

    alerts = client.get("/v1/intel/monitor/alerts").json()
    assert isinstance(alerts, list)


def test_bus_receives_session_events() -> None:
    s = client.post("/v1/sessions", json={"ingress": "web"}).json()
    client.post(
        "/v1/events",
        json={
            "schema_version": "0.1.0",
            "event_id": "bus-1",
            "session_id": s["session_id"],
            "ts": "2026-10-29T00:00:00Z",
            "ingress": "web",
            "type": "http_request",
            "canary": s["canary"],
            "summary": "bus test",
        },
    )
    recent = client.get("/v1/bus/recent").json()
    assert recent["backend"].startswith("memory")
    assert any(
        (e.get("payload") or {}).get("event_id") == "bus-1"
        or (e.get("payload") or {}).get("type") == "http_request"
        for e in recent["events"]
    )

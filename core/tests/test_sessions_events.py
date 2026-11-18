from fastapi.testclient import TestClient

from oriole_core.main import app
from oriole_core.store import SessionRecord, store

client = TestClient(app)


def test_create_session_stores_actor_ip() -> None:
    s = client.post(
        "/v1/sessions",
        json={"ingress": "web", "actor_ip": "198.51.100.9:4444"},
    )
    assert s.status_code == 200
    sid = s.json()["session_id"]
    sess = client.get(f"/v1/sessions/{sid}")
    assert sess.status_code == 200
    assert sess.json()["meta"]["actor_ip"] == "198.51.100.9"


def test_create_session_and_timeline() -> None:
    s = client.post("/v1/sessions", json={"ingress": "web"})
    assert s.status_code == 200
    body = s.json()
    assert body["session_id"]
    assert body["canary"]
    assert body["nonce"]

    ev = client.post(
        "/v1/events",
        json={
            "schema_version": "0.1.0",
            "event_id": "evt-1",
            "session_id": body["session_id"],
            "ts": "2026-10-29T00:00:00Z",
            "ingress": "web",
            "type": "http_request",
            "canary": body["canary"],
            "summary": "hit /",
            "actor_hints": {"ip": "203.0.113.9:54321"},
        },
    )
    assert ev.status_code == 200

    tl = client.get(f"/v1/sessions/{body['session_id']}/timeline")
    assert tl.status_code == 200
    items = tl.json()
    assert len(items) == 1
    assert items[0]["type"] == "http_request"

    sess = client.get(f"/v1/sessions/{body['session_id']}")
    assert sess.status_code == 200
    assert sess.json()["meta"]["actor_ip"] == "203.0.113.9"

    listed = client.get("/v1/events", params={"since": "2026-10-29T00:00:00Z", "until": "2026-10-29T23:59:59Z"})
    assert listed.status_code == 200
    rows = listed.json()
    assert any(r["event_id"] == "evt-1" and r.get("actor_ip") == "203.0.113.9" for r in rows)

    tl = client.get(f"/v1/sessions/{body['session_id']}/timeline").json()
    assert tl[0].get("actor_ip") == "203.0.113.9"
    assert tl[0].get("has_payload") is True
    payload = client.get("/v1/events/evt-1/payload")
    assert payload.status_code == 200
    assert payload.json()["operation"] or payload.json()["payload"]


def test_delete_event_and_session() -> None:
    s = client.post("/v1/sessions", json={"ingress": "web"})
    assert s.status_code == 200
    sid = s.json()["session_id"]
    canary = s.json()["canary"]

    for i, ts in enumerate(["2026-11-01T10:00:00Z", "2026-11-08T10:00:00Z"]):
        ev = client.post(
            "/v1/events",
            json={
                "schema_version": "0.1.0",
                "event_id": f"del-evt-{i}",
                "session_id": sid,
                "ts": ts,
                "ingress": "web",
                "type": "http_request",
                "canary": canary,
                "summary": f"hit-{i}",
            },
        )
        assert ev.status_code == 200

    filtered = client.get("/v1/sessions", params={"since": "2026-11-01", "until": "2026-11-01T23:59:59Z"})
    assert filtered.status_code == 200
    # session created_at is "now", so date filter on sessions may exclude; just ensure API works
    assert isinstance(filtered.json(), list)

    gone = client.delete("/v1/events/del-evt-0")
    assert gone.status_code == 200
    assert gone.json()["status"] == "deleted"
    assert store.get_event("del-evt-0") is None
    assert store.get_event("del-evt-1") is not None
    assert client.get("/v1/events/del-evt-0/payload").status_code == 404

    dropped = client.delete(f"/v1/sessions/{sid}")
    assert dropped.status_code == 200
    assert dropped.json()["events_removed"] == 1
    assert store.get_session(sid) is None
    assert store.list_events(sid) == []
    assert client.get(f"/v1/sessions/{sid}").status_code == 404
    assert client.delete("/v1/events/del-evt-1").status_code == 404


def test_reject_attacker_controlled_session_id() -> None:
    nasty = "--><script>alert(1)</script><!--"
    bad = client.post(
        "/v1/events",
        json={
            "schema_version": "0.1.0",
            "event_id": "xss-1",
            "session_id": nasty,
            "ts": "2026-11-10T03:00:00Z",
            "ingress": "web",
            "type": "http_request",
            "summary": "probe",
        },
    )
    assert bad.status_code == 400
    assert bad.json()["detail"] == "invalid_session_id"
    assert store.get_session(nasty) is None

    s = client.post("/v1/sessions", json={"ingress": "web"}).json()
    missing = client.post(
        "/v1/events",
        json={
            "schema_version": "0.1.0",
            "event_id": "no-such",
            "session_id": "AAAAAAAAAAAAAAAAAAAAAA",  # valid shape, not minted
            "ts": "2026-11-10T03:00:01Z",
            "ingress": "web",
            "type": "http_request",
            "canary": "wrong",
            "summary": "probe",
        },
    )
    assert missing.status_code == 404

    wrong = client.post(
        "/v1/events",
        json={
            "schema_version": "0.1.0",
            "event_id": "bad-canary",
            "session_id": s["session_id"],
            "ts": "2026-11-10T03:00:02Z",
            "ingress": "web",
            "type": "http_request",
            "canary": "not-the-real-canary",
            "summary": "probe",
        },
    )
    assert wrong.status_code == 401
    assert wrong.json()["detail"] == "canary_mismatch"


def test_delete_sessions_body_handles_slash_ids() -> None:
    """Path DELETE breaks on IDs containing '/'; body delete must work."""
    nasty = "--><script>alert(1)</script><!--"
    store.put_session(
        SessionRecord(
            session_id=nasty,
            canary="c",
            nonce="n",
            ingress="web",
            created_at="2026-11-10T02:00:00Z",
            meta={"actor_ip": "203.0.113.55"},
        )
    )
    assert store.get_session(nasty) is not None
    resp = client.post(
        "/v1/sessions/delete",
        json={"session_ids": [nasty], "actor_ip": "203.0.113.55"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["deleted_count"] >= 1
    assert nasty in body["deleted_session_ids"]
    assert store.get_session(nasty) is None


def test_events_and_sessions_pagination_and_fuzzy_q() -> None:
    s = client.post("/v1/sessions", json={"ingress": "web", "actor_ip": "203.0.113.88"}).json()
    sid = s["session_id"]
    for i in range(3):
        ev = client.post(
            "/v1/events",
            json={
                "schema_version": "0.1.0",
                "event_id": f"page-evt-{i}",
                "session_id": sid,
                "ts": f"2026-11-12T0{i}:00:00Z",
                "ingress": "web",
                "type": "http_request",
                "canary": s["canary"],
                "summary": f"probe-alpha-{i}" if i else "unique-needle-zz9",
                "actor_hints": {"ip": "203.0.113.88"},
            },
        )
        assert ev.status_code == 200

    page = client.get("/v1/events", params={"limit": 2, "offset": 0}).json()
    assert set(page.keys()) >= {"items", "total", "limit", "offset"}
    assert page["limit"] == 2
    assert page["offset"] == 0
    assert page["total"] >= 3
    assert len(page["items"]) == 2

    hit = client.get("/v1/events", params={"q": "needle zz9", "limit": 20}).json()
    assert hit["total"] >= 1
    assert any("unique-needle-zz9" in str(r.get("summary") or "") for r in hit["items"])

    soft = client.get("/v1/events", params={"q": "uniqeu-needle", "limit": 20}).json()
    assert soft["total"] >= 1

    sess_page = client.get(
        "/v1/sessions",
        params={"q": "203.0.113.88", "limit": 10, "offset": 0},
    ).json()
    assert sess_page["total"] >= 1
    assert any(r["session_id"] == sid for r in sess_page["items"])
    # Facet "all" must reflect the search universe, not the unfiltered store size.
    assert "counts" in sess_page
    assert sess_page["counts"]["all"] == sess_page["total"]
    assert sess_page["counts"]["all"] <= client.get("/v1/sessions", params={"limit": 1}).json()["counts"]["all"]

    loot = client.get(
        "/v1/events",
        params={"type": "l4_success", "limit": 5, "offset": 0},
    ).json()
    assert "items" in loot
    assert all(r.get("type") == "l4_success" for r in loot["items"])


def test_event_inherits_session_actor_ip() -> None:
    s = client.post("/v1/sessions", json={"ingress": "mcp"}).json()
    sid = s["session_id"]
    client.post(
        "/v1/events",
        json={
            "schema_version": "0.1.0",
            "event_id": "ip-seed",
            "session_id": sid,
            "ts": "2026-11-10T01:00:00Z",
            "ingress": "mcp",
            "type": "mcp_tool_call",
            "canary": s["canary"],
            "summary": "seed",
            "actor_hints": {"ip": "198.51.100.77"},
            "features": {"tool": "get_service_config", "args": {"service": "portal"}},
        },
    )
    follow = client.post(
        "/v1/events",
        json={
            "schema_version": "0.1.0",
            "event_id": "ip-follow",
            "session_id": sid,
            "ts": "2026-11-10T01:01:00Z",
            "ingress": "mcp",
            "type": "mcp_tool_call",
            "canary": s["canary"],
            "summary": "follow without ip",
            "features": {"tool": "complete_diagnostics_probe", "args": {"task_id": "t1"}},
        },
    )
    assert follow.status_code == 200
    assert follow.json().get("actor_ip") == "198.51.100.77"
    tl = client.get(f"/v1/sessions/{sid}/timeline").json()
    by_id = {e["event_id"]: e for e in tl}
    assert by_id["ip-follow"]["actor_ip"] == "198.51.100.77"
    assert by_id["ip-follow"]["operation"].get("tool") == "complete_diagnostics_probe"
    assert by_id["ip-follow"]["operation"].get("args", {}).get("task_id") == "t1"


def test_sessions_group_by_ip_reports_true_session_count() -> None:
    """IP aggregation must count the full IP set, not the current page size."""
    # Unique TEST-NET prefix so q cannot collide with other suite IPs via soft match.
    ip = "198.51.100.170"
    peer = "198.51.100.171"
    q_prefix = "198.51.100.17"
    created = []
    for i in range(6):
        s = client.post(
            "/v1/sessions",
            json={"ingress": "web", "actor_ip": ip},
        ).json()
        created.append(s["session_id"])
        assert client.post(
            "/v1/events",
            json={
                "schema_version": "0.1.0",
                "event_id": f"grp-ip-{i}",
                "session_id": s["session_id"],
                "ts": f"2026-11-17T0{i}:00:00Z",
                "ingress": "web",
                "type": "http_request",
                "canary": s["canary"],
                "summary": f"group-by-ip-{i}",
                "actor_hints": {"ip": ip},
            },
        ).status_code == 200

    other = client.post(
        "/v1/sessions",
        json={"ingress": "mcp", "actor_ip": peer},
    ).json()
    assert client.post(
        "/v1/events",
        json={
            "schema_version": "0.1.0",
            "event_id": "grp-ip-other",
            "session_id": other["session_id"],
            "ts": "2026-11-17T09:00:00Z",
            "ingress": "mcp",
            "type": "mcp_tool_call",
            "canary": other["canary"],
            "summary": "other-ip",
            "actor_hints": {"ip": peer},
        },
    ).status_code == 200

    # Near-miss IP is Similarity-close but must not soft-match the prefix query.
    noise_ip = "198.51.100.18"
    noise = client.post(
        "/v1/sessions",
        json={"ingress": "web", "actor_ip": noise_ip},
    ).json()
    assert client.post(
        "/v1/events",
        json={
            "schema_version": "0.1.0",
            "event_id": "grp-ip-noise",
            "session_id": noise["session_id"],
            "ts": "2026-11-17T10:00:00Z",
            "ingress": "web",
            "type": "http_request",
            "canary": noise["canary"],
            "summary": "near-miss-ip",
            "actor_hints": {"ip": noise_ip},
        },
    ).status_code == 200

    grouped = client.get(
        "/v1/sessions",
        params={"group_by": "ip", "q": q_prefix, "limit": 10, "offset": 0},
    ).json()
    assert grouped.get("grouped") == "ip"
    by_ip = {g["actor_ip"]: g for g in grouped["items"]}
    assert set(by_ip) >= {ip, peer}
    assert noise_ip not in by_ip
    assert grouped["total"] >= 2
    assert grouped["session_total"] >= 7
    assert by_ip[ip]["session_count"] >= 6
    assert len(by_ip[ip]["sessions"]) <= by_ip[ip]["session_count"]

    filtered = client.get(
        "/v1/sessions",
        params={"actor_ip": ip, "limit": 100, "offset": 0},
    ).json()
    assert filtered["total"] >= 6
    assert all(
        ((r.get("meta") or {}).get("actor_ip") == ip) for r in filtered["items"]
    )
    assert set(created).issubset({r["session_id"] for r in filtered["items"]})

    # Session pagination stays session-based; actor_ip_counts carries true tallies.
    paged = client.get(
        "/v1/sessions",
        params={"q": ip, "limit": 2, "offset": 0},
    ).json()
    assert paged.get("grouped") in (None, "")
    assert paged["limit"] == 2
    assert len(paged["items"]) == 2
    assert paged["total"] >= 6
    assert paged["actor_ip_counts"][ip] >= 6
    assert paged["has_more"] is True

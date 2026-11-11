"""OpenDir classify / verify / workspace / review reason."""

from __future__ import annotations

from unittest.mock import patch

from fastapi.testclient import TestClient

from oriole_core.intel.classify import derive_classification
from oriole_core.intel.verify import VerifyResult, assert_target_allowed, parse_listing, reset_verify_quota
from oriole_core.main import app

client = TestClient(app)


def test_derive_classification_platform_research() -> None:
    fp = {
        "hits": [
            {"family": "pentest_platform", "name": "CyberStrikeAI", "id": "platform-cyberstrikeai"},
            {"family": "ai_workspace", "name": "AI Agent Workspace", "id": "ai-workspace"},
        ]
    }
    listing = "Index of /\nAGENTS.md\nCyberStrikeAI console\n" + ("x" * 80)
    d = derive_classification(fingerprint=fp, listing_text=listing, paths=["AGENTS.md"], title="Index of /")
    assert d["classification"] in {"ai_security", "research", "ai"}
    assert d["axes"]["rules_confirmed"] is True


def test_derive_filename_only_gate() -> None:
    d = derive_classification(
        fingerprint={"hits": []},
        listing_text="",
        paths=["payload.exe", "shell.php"],
        title="",
    )
    assert d["classification"] == "useful"
    assert "filename_only_cannot_support_category" in d["review_reasons"]


def test_assert_target_blocks_private() -> None:
    try:
        assert_target_allowed("http://127.0.0.1/.env")
        raise AssertionError("expected block")
    except ValueError as exc:
        assert "private" in str(exc) or "blocked" in str(exc)


def test_parse_listing_index_of() -> None:
    html = """<html><title>Index of /loot</title><body><h1>Index of /loot</h1>
    <a href="AGENTS.md">AGENTS.md</a>
    <a href="runs/">runs/</a>
    <a href="../">Parent</a>
    </body></html>"""
    text, paths = parse_listing(html, "http://example.test/loot/")
    assert "AGENTS.md" in paths
    assert any(p.startswith("runs") for p in paths)
    assert "Index of" in text or "AGENTS.md" in text


def test_nominate_dedup_and_workspace() -> None:
    url = "http://203.0.113.200/dedup-test/"
    a = client.post(
        "/v1/intel/nominate",
        json={
            "url": url,
            "title": "Index of /",
            "listing_text": "Index of /\nAGENTS.md\nCLAUDE.md\n" + ("n" * 50),
            "paths": ["AGENTS.md", "CLAUDE.md"],
        },
    ).json()
    b = client.post(
        "/v1/intel/nominate",
        json={"url": url.rstrip("/"), "title": "Index of /", "listing_text": "updated listing text here"},
    ).json()
    assert a["id"] == b["id"]
    assert b.get("classification")

    ws = client.get("/v1/intel/workspace").json()
    assert "classification_counts" in ws
    assert "management_counts" in ws
    assert any(i["id"] == a["id"] for i in ws["items"])
    assert "summary" in ws["items"][0]


def test_review_irrelevant_requires_reason() -> None:
    nom = client.post(
        "/v1/intel/nominate",
        json={"url": "http://203.0.113.201/irr/", "title": "x", "listing_text": "hello world " * 10},
    ).json()
    bad = client.post(f"/v1/intel/{nom['id']}/review", json={"state": "irrelevant", "reason": ""})
    assert bad.status_code == 400
    ok = client.post(
        f"/v1/intel/{nom['id']}/review",
        json={"state": "irrelevant", "reason": "公开镜像无关内容"},
    )
    assert ok.status_code == 200
    body = ok.json()
    assert body["management_state"] == "excluded"
    assert body["classification"] == "irrelevant"

    restored = client.post(f"/v1/intel/{nom['id']}/review", json={"state": "restore", "reason": "误判"})
    assert restored.status_code == 200
    assert restored.json()["management_state"] == "pending"


def test_verify_uses_fetch_mock() -> None:
    reset_verify_quota()
    nom = client.post(
        "/v1/intel/nominate",
        json={"url": "http://203.0.113.202/live/", "title": "pending"},
    ).json()
    fake = VerifyResult(
        ok=True,
        url=nom["url"],
        status_code=200,
        listing_text="Index of /\nCyberStrikeAI\nAGENTS.md\n" + ("body " * 20),
        paths=["AGENTS.md", "CyberStrikeAI"],
        fetched_bytes=120,
        evidence={"status_code": 200, "fetched_bytes": 120, "path_sample": ["AGENTS.md"]},
    )
    with patch("oriole_core.intel.verify.fetch_listing", return_value=fake):
        out = client.post(f"/v1/intel/{nom['id']}/verify")
        assert out.status_code == 200
        body = out.json()
        assert body["paths"]
        assert body["evidence"].get("verify_ok") is True
        assert body["summary"]


def test_monitor_pause_unsubscribe() -> None:
    nom = client.post(
        "/v1/intel/nominate",
        json={
            "url": "http://203.0.113.203/mon/",
            "title": "Index of /",
            "listing_text": "AGENTS.md\nCyberStrikeAI console",
            "paths": ["AGENTS.md"],
        },
    ).json()
    sub = client.post("/v1/intel/monitor/subscribe", json={"candidate_id": nom["id"]}).json()
    assert sub["enabled"] is True
    assert client.get(f"/v1/intel/candidates/{nom['id']}").json()["management_state"] == "monitor"

    paused = client.post(f"/v1/intel/monitor/{sub['id']}/pause").json()
    assert paused["enabled"] is False
    resumed = client.post(f"/v1/intel/monitor/{sub['id']}/resume").json()
    assert resumed["enabled"] is True
    un = client.post(f"/v1/intel/monitor/{sub['id']}/unsubscribe")
    assert un.status_code == 200


def test_classification_endpoint() -> None:
    nom = client.post(
        "/v1/intel/nominate",
        json={"url": "http://203.0.113.204/cls/", "listing_text": "readme " * 20},
    ).json()
    bad = client.post(
        f"/v1/intel/{nom['id']}/classification",
        json={"classification": "threat", "reason": "short"},
    )
    assert bad.status_code == 400
    ok = client.post(
        f"/v1/intel/{nom['id']}/classification",
        json={"classification": "research", "reason": "人工确认安全研究目录内容"},
    )
    assert ok.status_code == 200
    assert ok.json()["classification"] == "research"
    assert ok.json()["classification_source"] == "human"

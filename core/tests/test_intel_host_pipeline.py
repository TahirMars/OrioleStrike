"""IP host aggregation + JEV gate + text sampling + host LLM brief."""

from __future__ import annotations

from unittest.mock import patch

from fastapi.testclient import TestClient

from oriole_core.intel.host_resolve import resolve_url_ip
from oriole_core.intel.hosts import get_host_service, reset_host_service
from oriole_core.intel.jev_client import decide_host
from oriole_core.intel.sample_fetch import classify_path, select_sample_targets
from oriole_core.main import app
from oriole_core.settings import get_settings

client = TestClient(app)


def test_resolve_literal_ip() -> None:
    ip, host = resolve_url_ip("http://203.0.113.88/loot/")
    assert ip == "203.0.113.88"
    assert host == "203.0.113.88"


def test_nominate_aggregates_by_ip() -> None:
    reset_host_service()
    a = client.post(
        "/v1/intel/nominate",
        json={
            "url": "http://203.0.113.91/a/",
            "title": "Index of /a",
            "source": "fofa",
            "listing_text": "Index of /\nAGENTS.md\n" + ("n" * 50),
            "paths": ["AGENTS.md", "run.py"],
        },
    ).json()
    b = client.post(
        "/v1/intel/nominate",
        json={
            "url": "http://203.0.113.91/b/",
            "title": "Index of /b",
            "source": "threatfox",
            "paths": ["payload.bin", "notes.txt"],
        },
    ).json()
    assert a["id"] != b["id"]
    hosts = client.get("/v1/intel/hosts").json()
    hit = next(h for h in hosts if h["ip"] == "203.0.113.91")
    assert set(hit["sources"]) >= {"fofa", "threatfox"}
    assert hit["candidate_count"] >= 2
    assert len(hit["urls"]) >= 2


def test_jev_fallback_and_pipeline() -> None:
    get_settings.cache_clear()
    reset_host_service()
    client.post(
        "/v1/intel/nominate",
        json={
            "url": "http://203.0.113.92/workspace/",
            "title": "Index of /",
            "source": "urlhaus",
            "listing_text": "Index of /\nCLAUDE.md\nbeacon.exe\n" + ("x" * 60),
            "paths": ["CLAUDE.md", "beacon.exe", "notes.txt"],
        },
    )
    host = client.post("/v1/intel/hosts/203.0.113.92/jev", json={}).json()
    assert host["pipeline_stage"] == "jev_done"
    assert host["classification"] in {
        "ai_security",
        "threat",
        "research",
        "ai",
        "useful",
        "irrelevant",
    }
    assert "jev" in host and host["jev"].get("source") in {"heuristic", "jev", "fallback_after_jev_error"}
    # force pipeline with mocked sample + analyze
    with patch("oriole_core.intel.hosts.HostService.run_sample") as rs, patch(
        "oriole_core.intel.hosts.HostService.run_analyze"
    ) as ra:
        rs.side_effect = lambda ip: get_host_service().get(ip)
        ra.side_effect = lambda ip: (
            setattr(get_host_service().get(ip), "pipeline_stage", "llm_done")
            or get_host_service()._save(get_host_service().get(ip))
            or get_host_service().get(ip)
        )
        # ensure needs_llm path: bump score
        h = get_host_service().get("203.0.113.92")
        assert h
        h.jev["needs_llm"] = True
        h.priority_score = 0.9
        get_host_service()._save(h)
        out = client.post("/v1/intel/hosts/203.0.113.92/pipeline", json={}).json()
        assert out["ip"] == "203.0.113.92"
        assert rs.called and ra.called


def test_sample_classify_and_select() -> None:
    assert classify_path("AGENTS.md") == "text"
    assert classify_path("payload.bin") == "binary"
    assert classify_path("beacon.exe") == "binary"

    class Cand:
        def __init__(self) -> None:
            self.url = "http://203.0.113.93/"
            self.paths = ["AGENTS.md", "loot.bin", "run.py", "shot.png"]

    picked = select_sample_targets([Cand()], max_files=3)
    kinds = {p["kind"] for p in picked}
    assert "text" in kinds
    assert any(p["path"].endswith(".bin") or p["path"].endswith(".png") for p in picked if p["kind"] == "binary")


def test_decide_host_fallback_no_key(monkeypatch) -> None:
    get_settings.cache_clear()
    monkeypatch.delenv("TYPESAFE_API_KEY", raising=False)
    monkeypatch.delenv("JEV_API_KEY", raising=False)
    get_settings.cache_clear()
    d = decide_host(
        {
            "ip": "203.0.113.1",
            "sources": ["threatfox"],
            "path_samples": ["shell.php", "AGENTS.md"],
            "title_samples": ["Index of /"],
            "fingerprint_families": ["ai_workspace"],
            "threat_intel_tags": ["c2"],
            "has_ai_markers": True,
            "has_ops_markers": True,
            "verify_ok_ratio": 1.0,
            "url_count": 2,
        }
    )
    assert d["needs_llm"] is True
    assert d["priority_score"] >= 0.65
    assert d["source"] == "heuristic"
    get_settings.cache_clear()


def test_host_review_and_workspace() -> None:
    reset_host_service()
    client.post(
        "/v1/intel/nominate",
        json={"url": "http://198.51.100.44/x/", "title": "Index of /", "source": "demo"},
    )
    reviewed = client.post(
        "/v1/intel/hosts/198.51.100.44/review",
        json={"state": "acknowledged", "reason": ""},
    ).json()
    assert reviewed["review_state"] == "acknowledged"
    assert reviewed["pipeline_stage"] == "reviewed"
    ws = client.get("/v1/intel/workspace").json()
    assert "hosts" in ws
    assert "host_count" in ws["hosts"]


def test_pipeline_run_endpoint() -> None:
    body = client.post("/v1/intel/pipeline/run?limit=5", json={}).json()
    assert "ran" in body
    assert "ips" in body

"""FOFA / Shodan discovery sources + PivotTrace query presets."""

from __future__ import annotations

from unittest.mock import patch

from fastapi.testclient import TestClient

from oriole_core.intel.discovery import FofaSource, ShodanSource, _fofa_url, _shodan_url
from oriole_core.intel.discovery_queries import (
    resolve_fofa_query,
    resolve_shodan_query,
)
from oriole_core.main import app
from oriole_core.settings import get_settings

client = TestClient(app)


def test_discovery_sources_include_fofa_shodan() -> None:
    ids = {s["id"] for s in client.get("/v1/intel/discovery/sources").json()}
    assert {"demo", "fofa", "shodan", "netlas", "leakix", "censys", "urlscan"} <= ids


def test_discovery_presets_endpoint() -> None:
    body = client.get("/v1/intel/discovery/presets").json()
    assert "fofa" in body and "shodan" in body
    fofa_ids = {p["id"] for p in body["fofa"]}
    assert "opendir" in fofa_ids or any("opendir" in (p.get("aliases") or []) for p in body["fofa"])
    assert any("ai-security" in (p.get("aliases") or [p["id"]]) for p in body["fofa"])


def test_resolve_fofa_presets() -> None:
    q, pid = resolve_fofa_query("opendir")
    assert pid == "opendir"
    assert 'title="Index of"' in q
    assert "Directory listing for" in q
    q2, pid2 = resolve_fofa_query("ai-security")
    assert pid2 == "ai-security"
    assert "CLAUDE.md" in q2 and "cobaltstrike.jar" in q2
    raw = '(title="Index of") && body="x"'
    assert resolve_fofa_query(raw) == (raw, "raw")
    free, free_id = resolve_fofa_query("AGENTS.md")
    assert free_id == "free-text"
    assert 'body="AGENTS.md"' in free


def test_resolve_shodan_presets() -> None:
    q, pid = resolve_shodan_query("ai-workspace")
    assert pid == "ai-workspace"
    assert 'http.title:"Index of"' in q
    assert 'http.html:"CLAUDE.md"' in q
    raw = 'http.title:"Index of" port:8000'
    assert resolve_shodan_query(raw) == (raw, "raw")


def test_fofa_url_builder() -> None:
    assert _fofa_url({"link": "https://a.example/loot/", "host": "ignored"}) == "https://a.example/loot/"
    assert _fofa_url({"host": "1.2.3.4:8080", "protocol": "http"}) == "http://1.2.3.4:8080/"
    assert _fofa_url({"ip": "9.9.9.9", "port": "443", "protocol": "https"}) == "https://9.9.9.9/"


def test_shodan_url_builder() -> None:
    assert (
        _shodan_url({"ip_str": "8.8.8.8", "port": 8000, "http": {"host": "box.example"}})
        == "http://box.example:8000/"
    )
    assert _shodan_url({"ip_str": "8.8.8.8", "port": 443}) == "https://8.8.8.8/"


def test_fofa_source_parses_results(monkeypatch) -> None:
    get_settings.cache_clear()
    monkeypatch.setenv("FOFA_API_KEY", "fofa-key")
    get_settings.cache_clear()
    assert FofaSource().configured() is True
    payload = {
        "error": False,
        "results": [
            ["evil.example:8080", "203.0.113.9", "8080", "http", "Index of /", "", "SimpleHTTP/0.6"],
            {
                "host": "other.example",
                "ip": "198.51.100.7",
                "port": "80",
                "protocol": "http",
                "title": "Directory listing for /",
                "link": "http://other.example/",
                "server": "",
            },
        ],
    }
    with patch("oriole_core.intel.discovery._http_json", return_value=payload) as mock_http:
        hits = FofaSource().search("opendir", limit=5)
    assert len(hits) == 2
    assert hits[0].source == "fofa"
    assert hits[0].url.startswith("http://")
    assert hits[1].url == "http://other.example/"
    called_url = mock_http.call_args.args[0]
    assert "key=fofa-key" in called_url
    assert "email=" not in called_url
    get_settings.cache_clear()


def test_shodan_source_parses_results(monkeypatch) -> None:
    get_settings.cache_clear()
    monkeypatch.setenv("SHODAN_API_KEY", "shodan-key")
    get_settings.cache_clear()
    payload = {
        "matches": [
            {
                "ip_str": "203.0.113.40",
                "port": 8000,
                "http": {"title": "Index of /", "html": "CLAUDE.md\nAGENTS.md", "host": "lab.example"},
                "data": "HTTP/1.0 200",
            }
        ]
    }
    with patch("oriole_core.intel.discovery._http_json", return_value=payload):
        hits = ShodanSource().search("ai-workspace", limit=3)
    assert len(hits) == 1
    assert hits[0].url == "http://lab.example:8000/"
    assert "CLAUDE.md" in hits[0].listing_text
    assert hits[0].raw.get("preset") == "ai-workspace"
    get_settings.cache_clear()


def test_p2_sources_assertion_still_holds() -> None:
    # Keep legacy coverage + new ids.
    ids = {s["id"] for s in client.get("/v1/intel/discovery/sources").json()}
    assert {"demo", "netlas", "leakix", "censys", "urlscan", "fofa", "shodan"} <= ids

"""ThreatFox / URLhaus feeds + multi-source tag merge + classification labels."""

from __future__ import annotations

from unittest.mock import patch

from fastapi.testclient import TestClient

from oriole_core.intel.classify import CLASSIFICATION_LABELS, derive_classification
from oriole_core.intel.discovery import ThreatFoxSource, UrlhausSource
from oriole_core.intel.sources_util import merge_source_tags
from oriole_core.main import app
from oriole_core.settings import get_settings

client = TestClient(app)


def test_merge_source_tags_dedupes() -> None:
    assert merge_source_tags("fofa", "shodan", "fofa+threatfox", ["urlhaus"]) == [
        "fofa",
        "shodan",
        "threatfox",
        "urlhaus",
    ]


def test_nominate_merges_source_tags() -> None:
    url = "http://203.0.113.77/multi-src/"
    a = client.post(
        "/v1/intel/nominate",
        json={"url": url, "title": "Index of /", "source": "fofa"},
    ).json()
    b = client.post(
        "/v1/intel/nominate",
        json={
            "url": url,
            "title": "Index of /",
            "source": "threatfox",
            "listing_text": "malware payload listing text here " + ("x" * 40),
        },
    ).json()
    assert a["id"] == b["id"]
    assert set(b["sources"]) >= {"fofa", "threatfox"}
    assert "fofa" in b["source"] and "threatfox" in b["source"]
    assert len(b["source_labels"]) >= 2
    assert b["classification"] in {"threat", "ai_security", "useful", "research", "ai"}
    assert b["classification_label"] in CLASSIFICATION_LABELS.values()


def test_threatfox_feed_classifies_as_threat() -> None:
    d = derive_classification(
        fingerprint={},
        listing_text="",
        paths=[],
        title="",
        sources=["threatfox"],
        threat_meta={"malware": "Emotet", "tags": ["botnet"]},
    )
    assert d["classification"] == "threat"
    assert d["classification_label"] == "其他威胁"
    assert d["axes"]["intel_feed"] is True


def test_ai_security_label() -> None:
    d = derive_classification(
        fingerprint={
            "hits": [
                {"family": "ai_workspace", "name": "AI"},
                {"family": "pentest_platform", "name": "CyberStrikeAI"},
            ]
        },
        listing_text="Index of /\nAGENTS.md\npayload\n" + ("n" * 50),
        paths=["AGENTS.md", "payload.bin"],
        title="Index of /",
    )
    assert d["classification"] == "ai_security"
    assert d["classification_label"] == "AI威胁"


def test_threatfox_source_parses(monkeypatch) -> None:
    get_settings.cache_clear()
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "abuse-key")
    get_settings.cache_clear()
    payload = {
        "query_status": "ok",
        "data": [
            {
                "id": "1",
                "ioc": "http://198.51.100.9/gate.php",
                "ioc_type": "url",
                "threat_type": "botnet_cc",
                "malware": "win.emotet",
                "malware_printable": "Emotet",
                "tags": ["c2"],
            },
            {
                "id": "2",
                "ioc": "evil.example",
                "ioc_type": "domain",
                "threat_type": "payload_delivery",
                "malware_printable": "AgentTesla",
                "tags": [],
            },
        ],
    }
    with patch("oriole_core.intel.discovery._http_json", return_value=payload):
        hits = ThreatFoxSource().search("opendir", limit=5)
    assert len(hits) == 2
    assert hits[0].source == "threatfox"
    assert hits[0].threat_intel["malware"] == "Emotet"
    assert hits[1].url.startswith("http://evil.example")
    get_settings.cache_clear()


def test_urlhaus_source_parses(monkeypatch) -> None:
    get_settings.cache_clear()
    monkeypatch.setenv("URLHAUS_AUTH_KEY", "uh-key")
    get_settings.cache_clear()
    payload = {
        "query_status": "ok",
        "urls": [
            {
                "id": "9",
                "url": "http://203.0.113.50/payload.bin",
                "url_status": "online",
                "host": "203.0.113.50",
                "threat": "malware_download",
                "tags": ["elf", "mirai"],
                "urlhaus_reference": "https://urlhaus.abuse.ch/url/9/",
            }
        ],
    }
    with patch("oriole_core.intel.discovery._http_json", return_value=payload):
        hits = UrlhausSource().search("threat", limit=3)
    assert len(hits) == 1
    assert hits[0].source == "urlhaus"
    assert "mirai" in hits[0].threat_intel["tags"]
    get_settings.cache_clear()


def test_sources_endpoint_lists_new_feeds() -> None:
    ids = {s["id"] for s in client.get("/v1/intel/discovery/sources").json()}
    assert {"threatfox", "urlhaus"} <= ids

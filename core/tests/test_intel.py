from fastapi.testclient import TestClient

from oriole_core.main import app

client = TestClient(app)


def test_intel_nominate_analyze_cyberstrike() -> None:
    nom = client.post(
        "/v1/intel/nominate",
        json={
            "url": "http://203.0.113.10:8080/",
            "title": "Index of /",
            "listing_text": "AGENTS.md\nCLAUDE.md\nCyberStrikeAI console login\nruns/session-1.jsonl",
            "paths": ["AGENTS.md", "CLAUDE.md", "runs/session-1.jsonl"],
            "source": "manual",
        },
    )
    assert nom.status_code == 200
    body = nom.json()
    families = {h["family"] for h in body["fingerprint"]["hits"]}
    assert "open_directory" in families or "ai_workspace" in families
    assert "pentest_platform" in families
    assert any(h["name"] == "CyberStrikeAI" for h in body["fingerprint"]["hits"])

    cid = body["id"]
    ana = client.post(f"/v1/intel/{cid}/analyze")
    assert ana.status_code == 200
    assert ana.json()["llm_analysis"]["summary"]
    assert "pentest_platform" in ana.json()["llm_analysis"]["asset_types"]

    rev = client.post(f"/v1/intel/{cid}/review", json={"state": "useful"})
    assert rev.status_code == 200
    assert rev.json()["review_state"] == "useful"

    listed = client.get("/v1/intel/candidates")
    assert any(i["id"] == cid for i in listed.json())


def test_intel_artex_fingerprint() -> None:
    nom = client.post(
        "/v1/intel/nominate",
        json={
            "url": "https://example.invalid/artex/",
            "title": "ARTEX Platform",
            "listing_text": "Welcome to ARTEX AI pentest console",
        },
    )
    assert nom.status_code == 200
    assert any(h["name"] == "ARTEX" for h in nom.json()["fingerprint"]["hits"])

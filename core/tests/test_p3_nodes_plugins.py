"""P3-01 nodes/config center + P3-04 signed plugin catalog."""

from __future__ import annotations

from fastapi.testclient import TestClient

from oriole_core.config_center import get_config_center
from oriole_core.main import app, bootstrap_persist
from oriole_core.nodes import get_node_registry
from oriole_core.plugins_repo import get_plugin_repo, verify_signature

client = TestClient(app)


def test_node_register_heartbeat_and_list() -> None:
    reg = client.post(
        "/v1/nodes/register",
        json={
            "node_id": "edge-web-1",
            "role": "web",
            "endpoints": {"http": "http://oriole-edge-web:8081"},
            "labels": {"zone": "honeynet"},
        },
    )
    assert reg.status_code == 200
    assert reg.json()["status"] == "online"

    hb = client.post(
        "/v1/nodes/heartbeat",
        json={"node_id": "edge-web-1", "status": "online", "config_version": "cfg-x"},
    )
    assert hb.status_code == 200
    assert hb.json()["config_version"] == "cfg-x"

    listed = client.get("/v1/nodes")
    assert any(n["node_id"] == "edge-web-1" for n in listed.json())


def test_config_publish_pull_activate() -> None:
    pub = client.post(
        "/v1/config/publish",
        json={
            "note": "p3-test",
            "actor": "test",
            "activate": True,
            "payload": {
                "schema_version": "oriole-config-1",
                "features": {"l4": False},
                "l4_distribution": {
                    "mode": "proof_only",
                    "allowlist": ["noop", "mcp_tool_chain"],
                    "require_signature": True,
                },
            },
        },
    )
    assert pub.status_code == 200
    ver = pub.json()["version"]

    active = client.get("/v1/config/active")
    assert active.status_code == 200
    assert active.json()["version"] == ver

    pull = client.get("/v1/config/pull", params={"node_id": "edge-web-1"})
    assert pull.status_code == 200
    assert pull.json()["version"] == ver

    bootstrap_persist()
    assert get_config_center().active() is not None
    assert get_config_center().active().version == ver


def test_plugin_catalog_signed_and_distribute() -> None:
    cat = client.get("/v1/plugins/catalog")
    assert cat.status_code == 200
    body = cat.json()
    assert body["policy"]["mode"] in {"proof_only", "allowlist", "deny"}
    ids = {p["plugin_id"] for p in body["plugins"]}
    assert "mcp_tool_chain" in ids

    v = client.get("/v1/plugins/mcp_tool_chain/verify")
    assert v.status_code == 200
    assert v.json()["ok"] is True

    dist = client.get("/v1/plugins/mcp_tool_chain/distribute")
    assert dist.status_code == 200
    assert dist.json()["allowed"] is True

    m = get_plugin_repo().get("mcp_tool_chain")
    assert m is not None
    assert verify_signature(m.plugin_id, m.version, m.level, m.proof_only, m.payload, m.signature)


def test_plugin_policy_blocks_unknown(monkeypatch) -> None:
    monkeypatch.setenv("ORIOLE_L4", "on")
    monkeypatch.setenv("ORIOLE_PLUGIN_ENFORCE", "on")
    from oriole_core.settings import get_settings

    get_settings.cache_clear()
    try:
        denied = client.post(
            "/v1/counter/run/not_a_real_plugin",
            json={"session_id": "s1", "require_approval": False, "auto_approved": True},
        )
        assert denied.status_code == 200
        assert denied.json()["status"] in {"error", "denied"}
    finally:
        monkeypatch.setenv("ORIOLE_L4", "off")
        get_settings.cache_clear()


def test_nodes_survive_rehydrate() -> None:
    client.post(
        "/v1/nodes/register",
        json={"node_id": "edge-mcp-1", "role": "mcp"},
    )
    bootstrap_persist()
    assert get_node_registry().get("edge-mcp-1") is not None
    assert get_plugin_repo().verify("noop")["ok"] is True

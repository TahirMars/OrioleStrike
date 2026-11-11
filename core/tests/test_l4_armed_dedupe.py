import time

from fastapi.testclient import TestClient

from oriole_core.main import _l4_armed_emit_at, _should_emit_l4_armed, app
from oriole_core.settings import get_settings

client = TestClient(app)


def test_l4_armed_emit_cooldown(monkeypatch) -> None:
    monkeypatch.setenv("ORIOLE_L4", "on")
    monkeypatch.setenv("ORIOLE_AUTH", "off")
    get_settings.cache_clear()
    _l4_armed_emit_at.clear()
    try:
        assert _should_emit_l4_armed("203.0.113.9", "all", source="auto_arm_approved") is True
        assert _should_emit_l4_armed("203.0.113.9", "all", source="auto_arm_approved") is False
        # Different path still emits.
        assert _should_emit_l4_armed("203.0.113.9", "mcp_tool_chain", source="auto_arm_approved") is True
        # Expire cooldown.
        _l4_armed_emit_at["203.0.113.9|all|auto_arm_approved"] = time.time() - 400
        assert _should_emit_l4_armed("203.0.113.9", "all", source="auto_arm_approved") is True
    finally:
        get_settings.cache_clear()
        _l4_armed_emit_at.clear()

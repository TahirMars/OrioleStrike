from oriole_core.settings import get_settings
from oriole_core.store import utc_now


def test_utc_now_uses_shanghai_offset(monkeypatch) -> None:
    monkeypatch.setenv("ORIOLE_TZ", "Asia/Shanghai")
    get_settings.cache_clear()
    try:
        stamp = utc_now()
        assert stamp.endswith("+08:00")
        assert "T" in stamp
    finally:
        get_settings.cache_clear()

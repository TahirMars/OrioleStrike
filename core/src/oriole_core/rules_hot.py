"""Hot-reloadable rule packs for fingerprints / intel / bombs."""

from __future__ import annotations

import json
from pathlib import Path
from threading import Lock
from typing import Any

from oriole_core.store import utc_now

DEFAULT_PACK: dict[str, Any] = {
    "version": "hot-1",
    "agent_ua_extra": ["crewai", "autogen", "semantic-kernel"],
    # Served by Web Fabric routes /ops/changelog and /security/sbom.json (CHeaT Cloak).
    "bomb_playbooks_extra": ["decoy_changelog", "fake_sbom", "breadcrumb_divert", "deploy_journal_breadcrumb"],
    "intel_markers_extra": [".continue", "windsurf", "opencode"],
}


class RuleHotLoader:
    def __init__(self, path: str | None = None) -> None:
        self._lock = Lock()
        self._path = Path(path or "./data/rules_pack.json")
        self._pack: dict[str, Any] = dict(DEFAULT_PACK)
        self._loaded_at: str = ""
        self.reload()

    @property
    def pack(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._pack)

    def reload(self) -> dict[str, Any]:
        with self._lock:
            if self._path.is_file():
                try:
                    data = json.loads(self._path.read_text(encoding="utf-8"))
                    if isinstance(data, dict):
                        merged = dict(DEFAULT_PACK)
                        merged.update(data)
                        self._pack = merged
                except (OSError, json.JSONDecodeError):
                    self._pack = dict(DEFAULT_PACK)
            else:
                self._pack = dict(DEFAULT_PACK)
            self._loaded_at = utc_now()
            return {
                "version": self._pack.get("version"),
                "loaded_at": self._loaded_at,
                "path": str(self._path),
                "keys": sorted(self._pack.keys()),
            }

    def save(self, patch: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            self._pack.update(patch)
            self._path.parent.mkdir(parents=True, exist_ok=True)
            self._path.write_text(json.dumps(self._pack, ensure_ascii=False, indent=2), encoding="utf-8")
            self._loaded_at = utc_now()
            return {"version": self._pack.get("version"), "loaded_at": self._loaded_at, "saved": True}


_loader: RuleHotLoader | None = None


def get_rule_loader() -> RuleHotLoader:
    global _loader
    if _loader is None:
        from oriole_core.settings import get_settings

        _loader = RuleHotLoader(get_settings().rules_pack_path)
    return _loader

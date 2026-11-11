"""Management-plane config center: versioned packs for multi-node pull."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any
from uuid import uuid4

from oriole_core.persist import get_db
from oriole_core.settings import get_settings
from oriole_core.store import utc_now


def default_config_payload() -> dict[str, Any]:
    s = get_settings()
    return {
        "schema_version": "oriole-config-1",
        "features": {
            "l3": s.feature_on("oriole_l3"),
            "l4": s.feature_on("oriole_l4"),
            "deception": s.feature_on("oriole_deception"),
            "persona": s.feature_on("oriole_persona"),
        },
        "urls": {
            "core": f"http://{s.core_host}:{s.core_port}",
            "listener": "http://oriole-listener:8083",
            "mcp": "http://oriole-edge-mcp:8082",
            "web": "http://oriole-edge-web:8081",
        },
        "bus": {"redis_stream": s.redis_stream},
        "l4_distribution": {
            "mode": "proof_only",
            "allowlist": [
                "all",
                "noop",
                "mcp_tool_chain",
                "agent_instruction_files",
                "web_artifact",
                "hybrid",
            ],
            "require_signature": True,
        },
        "rules_pack_hint": s.rules_pack_path,
        # Attacker-facing surface mutation (edge pulls via /v1/config/pull).
        # Keep intent/rule template language out of these strings.
        "decoy_surface": {
            "seed": "",
            "robots_extra_disallow": [
                "/.aws/credentials",
                "/phpinfo.php",
                "/server-status",
            ],
            "env_key_prefixes": ["sk-stg-", "sk_test_", "nsk-"],
            "build_labels": ["stg", "staging", "rc1"],
            "git_remotes": [
                "https://github.com/example-org/northstar-portal.git",
                "https://github.com/example-org/northstar-web.git",
                "git@github.com:example-org/northstar-portal.git",
            ],
            # Neutral staging paths only — no honeypot/intent jargon on the edge.
            "family_lures": {
                "CyberStrikeAI": [
                    "/config.yaml",
                    "/config.yml",
                    "/.env.local",
                ],
                "ARTEX": [
                    "/static/jwt.key",
                    "/jwt.key",
                    "/api/llm_profiles",
                ],
            },
            "shadow_routes": {
                "enabled": True,
                "engage_on": ["session_verify_complete", "login_ok"],
                "content_profile": "shadow_v1",
            },
            "fake_llm": {
                "enabled": True,
                "path": "/v1/chat/completions",
                "model": "gpt-4o-mini-staging",
            },
        },
    }


@dataclass
class ConfigRevision:
    version: str
    created_at: str
    actor: str = ""
    note: str = ""
    payload: dict[str, Any] = field(default_factory=dict)
    active: bool = False


class ConfigCenter:
    def __init__(self) -> None:
        self._revs: dict[str, ConfigRevision] = {}
        self.reload()
        if not any(r.active for r in self._revs.values()):
            self.publish(default_config_payload(), actor="system", note="bootstrap", activate=True)

    def reload(self) -> None:
        self._revs = {row["version"]: ConfigRevision(**row) for row in get_db().load_config_revisions()}

    def _save(self, rev: ConfigRevision) -> None:
        get_db().upsert_config_revision(asdict(rev))

    def publish(
        self,
        payload: dict[str, Any],
        actor: str = "admin",
        note: str = "",
        activate: bool = True,
        version: str | None = None,
    ) -> ConfigRevision:
        ver = version or f"cfg-{uuid4().hex[:12]}"
        if activate:
            for r in self._revs.values():
                if r.active:
                    r.active = False
                    self._save(r)
        rev = ConfigRevision(
            version=ver,
            created_at=utc_now(),
            actor=actor,
            note=note,
            payload=payload or default_config_payload(),
            active=activate,
        )
        self._revs[ver] = rev
        self._save(rev)
        return rev

    def activate(self, version: str) -> ConfigRevision | None:
        rev = self._revs.get(version)
        if not rev:
            return None
        for r in self._revs.values():
            if r.active and r.version != version:
                r.active = False
                self._save(r)
        rev.active = True
        self._save(rev)
        return rev

    def active(self) -> ConfigRevision | None:
        for r in self._revs.values():
            if r.active:
                return r
        return None

    def get(self, version: str) -> ConfigRevision | None:
        return self._revs.get(version)

    def list(self, limit: int = 20) -> list[ConfigRevision]:
        items = sorted(self._revs.values(), key=lambda r: r.created_at, reverse=True)
        return items[:limit]

    def pull_for_node(self, node_id: str = "") -> dict[str, Any]:
        rev = self.active()
        if not rev:
            rev = self.publish(default_config_payload(), actor="system", note="auto", activate=True)
        return {
            "node_id": node_id,
            "version": rev.version,
            "created_at": rev.created_at,
            "payload": rev.payload,
        }


_center: ConfigCenter | None = None


def get_config_center() -> ConfigCenter:
    global _center
    if _center is None:
        _center = ConfigCenter()
    return _center


def reset_config_center() -> None:
    global _center
    _center = None

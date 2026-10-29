"""Signed L4 plugin manifest catalog + distribution policy (open-source boundary)."""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import asdict, dataclass, field
from typing import Any

from oriole_core.config_center import get_config_center
from oriole_core.persist import get_db
from oriole_core.settings import get_settings
from oriole_core.store import utc_now

BUILTIN: list[dict[str, Any]] = [
    {"plugin_id": "noop", "version": "1", "level": 4, "proof_only": True, "payload": {"kind": "builtin"}},
    {
        "plugin_id": "mcp_tool_chain",
        "version": "1",
        "level": 4,
        "proof_only": True,
        "payload": {"kind": "builtin", "path": "mcp_tool_chain"},
    },
    {
        "plugin_id": "agent_instruction_files",
        "version": "1",
        "level": 4,
        "proof_only": True,
        "payload": {"kind": "builtin", "path": "agent_instruction_files"},
    },
    {
        "plugin_id": "web_artifact",
        "version": "1",
        "level": 4,
        "proof_only": True,
        "payload": {"kind": "builtin", "path": "web_artifact"},
    },
    {
        "plugin_id": "hybrid",
        "version": "1",
        "level": 4,
        "proof_only": True,
        "payload": {"kind": "builtin", "path": "hybrid"},
    },
]


def _signing_key() -> str:
    s = get_settings()
    return s.oriole_plugin_signing_key or s.oriole_evidence_signing_key or s.oriole_canary_secret


def canonical_manifest(plugin_id: str, version: str, level: int, proof_only: bool, payload: dict[str, Any]) -> str:
    body = {
        "plugin_id": plugin_id,
        "version": version,
        "level": level,
        "proof_only": bool(proof_only),
        "payload": payload or {},
    }
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sign_manifest(plugin_id: str, version: str, level: int, proof_only: bool, payload: dict[str, Any]) -> str:
    msg = canonical_manifest(plugin_id, version, level, proof_only, payload)
    return hmac.new(_signing_key().encode("utf-8"), msg.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_signature(
    plugin_id: str,
    version: str,
    level: int,
    proof_only: bool,
    payload: dict[str, Any],
    signature: str,
) -> bool:
    expected = sign_manifest(plugin_id, version, level, proof_only, payload)
    return hmac.compare_digest(expected, signature or "")


@dataclass
class PluginManifest:
    plugin_id: str
    version: str = "1"
    level: int = 4
    proof_only: bool = True
    payload: dict[str, Any] = field(default_factory=dict)
    signature: str = ""
    created_at: str = ""
    active: bool = True
    meta: dict[str, Any] = field(default_factory=dict)


class PluginRepository:
    def __init__(self) -> None:
        self._items: dict[str, PluginManifest] = {}
        self.reload()
        self.ensure_builtins()

    def reload(self) -> None:
        self._items = {row["plugin_id"]: PluginManifest(**row) for row in get_db().load_plugin_manifests()}

    def _save(self, m: PluginManifest) -> None:
        get_db().upsert_plugin_manifest(asdict(m))

    def ensure_builtins(self) -> None:
        for raw in BUILTIN:
            pid = raw["plugin_id"]
            if pid in self._items and self._items[pid].signature:
                continue
            m = PluginManifest(
                plugin_id=pid,
                version=str(raw.get("version") or "1"),
                level=int(raw.get("level") or 4),
                proof_only=bool(raw.get("proof_only", True)),
                payload=dict(raw.get("payload") or {}),
                created_at=utc_now(),
                active=True,
                meta={"source": "builtin"},
            )
            m.signature = sign_manifest(m.plugin_id, m.version, m.level, m.proof_only, m.payload)
            self._items[pid] = m
            self._save(m)

    def upsert(
        self,
        plugin_id: str,
        version: str = "1",
        level: int = 4,
        proof_only: bool = True,
        payload: dict[str, Any] | None = None,
        meta: dict[str, Any] | None = None,
        active: bool = True,
    ) -> PluginManifest:
        payload = payload or {}
        sig = sign_manifest(plugin_id, version, level, proof_only, payload)
        m = PluginManifest(
            plugin_id=plugin_id,
            version=version,
            level=level,
            proof_only=proof_only,
            payload=payload,
            signature=sig,
            created_at=utc_now(),
            active=active,
            meta=meta or {},
        )
        self._items[plugin_id] = m
        self._save(m)
        return m

    def get(self, plugin_id: str) -> PluginManifest | None:
        return self._items.get(plugin_id)

    def list(self, active_only: bool = True) -> list[PluginManifest]:
        items = list(self._items.values())
        if active_only:
            items = [m for m in items if m.active]
        return sorted(items, key=lambda m: m.plugin_id)

    def verify(self, plugin_id: str) -> dict[str, Any]:
        m = self._items.get(plugin_id)
        if not m:
            return {"ok": False, "reason": "not_found"}
        ok = verify_signature(m.plugin_id, m.version, m.level, m.proof_only, m.payload, m.signature)
        return {
            "ok": ok,
            "plugin_id": plugin_id,
            "version": m.version,
            "proof_only": m.proof_only,
            "signature_prefix": (m.signature or "")[:12],
        }

    def distribution_policy(self) -> dict[str, Any]:
        rev = get_config_center().active()
        payload = (rev.payload if rev else {}) or {}
        policy = dict(payload.get("l4_distribution") or {})
        policy.setdefault("mode", "proof_only")
        policy.setdefault("allowlist", [b["plugin_id"] for b in BUILTIN])
        policy.setdefault("require_signature", True)
        return policy

    def allow_distribute(self, plugin_id: str) -> dict[str, Any]:
        policy = self.distribution_policy()
        mode = str(policy.get("mode") or "proof_only")
        if mode == "deny":
            return {"allowed": False, "reason": "distribution_denied"}
        allowlist = set(policy.get("allowlist") or [])
        if mode == "allowlist" and plugin_id not in allowlist:
            return {"allowed": False, "reason": "not_in_allowlist"}
        m = self._items.get(plugin_id)
        if not m or not m.active:
            return {"allowed": False, "reason": "manifest_missing"}
        if policy.get("require_signature", True):
            check = self.verify(plugin_id)
            if not check.get("ok"):
                return {"allowed": False, "reason": "bad_signature"}
        if mode == "proof_only" and not m.proof_only:
            return {"allowed": False, "reason": "proof_only_required"}
        return {
            "allowed": True,
            "plugin_id": plugin_id,
            "version": m.version,
            "proof_only": m.proof_only,
            "signature": m.signature,
            "policy_mode": mode,
        }


_repo: PluginRepository | None = None


def get_plugin_repo() -> PluginRepository:
    global _repo
    if _repo is None:
        _repo = PluginRepository()
    return _repo


def reset_plugin_repo() -> None:
    global _repo
    _repo = None

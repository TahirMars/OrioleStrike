"""Multi-node honeynet registry (edge web/mcp/listener heartbeats)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from oriole_core.persist import get_db
from oriole_core.store import utc_now

KNOWN_ROLES = frozenset({"web", "mcp", "listener", "ssh", "core", "labs", "other"})


@dataclass
class NodeRecord:
    node_id: str
    role: str
    status: str = "unknown"
    labels: dict[str, Any] = field(default_factory=dict)
    endpoints: dict[str, Any] = field(default_factory=dict)
    meta: dict[str, Any] = field(default_factory=dict)
    created_at: str = ""
    last_seen: str = ""
    config_version: str = ""


class NodeRegistry:
    def __init__(self) -> None:
        self._nodes: dict[str, NodeRecord] = {}
        self.reload()

    def reload(self) -> None:
        self._nodes = {row["node_id"]: NodeRecord(**row) for row in get_db().load_nodes()}

    def _save(self, node: NodeRecord) -> None:
        get_db().upsert_node(asdict(node))

    def register(
        self,
        node_id: str,
        role: str,
        labels: dict[str, Any] | None = None,
        endpoints: dict[str, Any] | None = None,
        meta: dict[str, Any] | None = None,
        config_version: str = "",
    ) -> NodeRecord:
        if not node_id:
            raise ValueError("node_id_required")
        role = (role or "other").lower()
        if role not in KNOWN_ROLES:
            role = "other"
        now = utc_now()
        existing = self._nodes.get(node_id)
        if existing:
            existing.role = role
            existing.status = "online"
            if labels:
                existing.labels.update(labels)
            if endpoints:
                existing.endpoints.update(endpoints)
            if meta:
                existing.meta.update(meta)
            if config_version:
                existing.config_version = config_version
            existing.last_seen = now
            self._save(existing)
            return existing
        node = NodeRecord(
            node_id=node_id,
            role=role,
            status="online",
            labels=labels or {},
            endpoints=endpoints or {},
            meta=meta or {},
            created_at=now,
            last_seen=now,
            config_version=config_version,
        )
        self._nodes[node_id] = node
        self._save(node)
        return node

    def heartbeat(
        self,
        node_id: str,
        status: str = "online",
        meta: dict[str, Any] | None = None,
        config_version: str = "",
    ) -> NodeRecord | None:
        node = self._nodes.get(node_id)
        if not node:
            return None
        node.status = status or "online"
        node.last_seen = utc_now()
        if meta:
            node.meta.update(meta)
        if config_version:
            node.config_version = config_version
        self._save(node)
        return node

    def get(self, node_id: str) -> NodeRecord | None:
        return self._nodes.get(node_id)

    def list(self, role: str | None = None) -> list[NodeRecord]:
        items = list(self._nodes.values())
        if role:
            items = [n for n in items if n.role == role]
        return sorted(items, key=lambda n: n.last_seen, reverse=True)

    def summary(self) -> dict[str, Any]:
        by_role: dict[str, int] = {}
        online = 0
        for n in self._nodes.values():
            by_role[n.role] = by_role.get(n.role, 0) + 1
            if n.status == "online":
                online += 1
        return {"total": len(self._nodes), "online": online, "by_role": by_role}


_registry: NodeRegistry | None = None


def get_node_registry() -> NodeRegistry:
    global _registry
    if _registry is None:
        _registry = NodeRegistry()
    return _registry


def reset_node_registry() -> None:
    global _registry
    _registry = None

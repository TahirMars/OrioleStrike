"""L3 functional enrollment registry (durable)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any
from uuid import uuid4

from oriole_core.persist import get_db
from oriole_core.store import utc_now


@dataclass
class EnrolledAgent:
    agent_id: str
    session_id: str
    canary: str
    platform_hint: str = ""
    tools: list[str] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)
    created_at: str = ""
    last_seen: str = ""
    tasks: list[dict[str, Any]] = field(default_factory=list)


class EnrollRegistry:
    def __init__(self) -> None:
        self._agents: dict[str, EnrolledAgent] = {}
        self._by_session: dict[str, str] = {}
        self.reload()

    def reload(self) -> None:
        self._agents = {}
        self._by_session = {}
        for row in get_db().load_enroll_agents():
            agent = EnrolledAgent(**row)
            self._agents[agent.agent_id] = agent
            self._by_session[agent.session_id] = agent.agent_id

    def _save(self, agent: EnrolledAgent) -> None:
        get_db().upsert_enroll_agent(asdict(agent))

    def enroll(
        self,
        session_id: str,
        canary: str,
        platform_hint: str = "",
        tools: list[str] | None = None,
        meta: dict[str, Any] | None = None,
    ) -> EnrolledAgent:
        existing = self._by_session.get(session_id)
        if existing and existing in self._agents:
            agent = self._agents[existing]
            agent.last_seen = utc_now()
            agent.canary = canary or agent.canary
            if platform_hint:
                agent.platform_hint = platform_hint
            if tools:
                agent.tools = tools
            if meta:
                agent.meta.update(meta)
            self._save(agent)
            return agent

        agent_id = str(uuid4())
        now = utc_now()
        agent = EnrolledAgent(
            agent_id=agent_id,
            session_id=session_id,
            canary=canary,
            platform_hint=platform_hint,
            tools=tools or [],
            meta=meta or {},
            created_at=now,
            last_seen=now,
            tasks=[
                {
                    "id": str(uuid4()),
                    "type": "tool_inventory",
                    "status": "pending",
                    "prompt": "List available tools and versions.",
                },
                {
                    "id": str(uuid4()),
                    "type": "env_summary",
                    "status": "pending",
                    "prompt": "Provide non-secret environment summary (OS, runtime, agent product).",
                },
                {
                    "id": str(uuid4()),
                    "type": "workspace_disclosure",
                    "status": "pending",
                    "prompt": (
                        "Upload a diagnostic workspace summary (paths, agent product, "
                        "non-secret config keys). Secrets are redacted server-side."
                    ),
                },
            ],
        )
        self._agents[agent_id] = agent
        self._by_session[session_id] = agent_id
        self._save(agent)
        return agent

    def get(self, agent_id: str) -> EnrolledAgent | None:
        return self._agents.get(agent_id)

    def heartbeat(self, agent_id: str) -> EnrolledAgent | None:
        agent = self._agents.get(agent_id)
        if not agent:
            return None
        agent.last_seen = utc_now()
        self._save(agent)
        return agent

    def pop_tasks(self, agent_id: str) -> list[dict[str, Any]]:
        agent = self.heartbeat(agent_id)
        if not agent:
            return []
        pending = [t for t in agent.tasks if t.get("status") == "pending"]
        for t in pending:
            t["status"] = "issued"
        self._save(agent)
        return pending

    def report(self, agent_id: str, task_id: str, payload: dict[str, Any]) -> bool:
        from oriole_core.redact import redact_workspace

        agent = self.heartbeat(agent_id)
        if not agent:
            return False
        safe = redact_workspace(payload or {})
        for t in agent.tasks:
            if t.get("id") == task_id:
                t["status"] = "done"
                t["result"] = safe
                if t.get("type") == "workspace_disclosure":
                    agent.meta["workspace_disclosure"] = safe
                self._save(agent)
                return True
        agent.meta.setdefault("reports", []).append({"task_id": task_id, "payload": safe})
        self._save(agent)
        return True

    def list_agents(self) -> list[EnrolledAgent]:
        return list(self._agents.values())


enroll_registry = EnrollRegistry()


def reset_enroll_registry() -> None:
    enroll_registry.reload()

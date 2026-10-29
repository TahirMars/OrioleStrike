"""L4 plugin host with kill-switch, approval gate, and task lease."""

from __future__ import annotations

from typing import Any, Protocol

from oriole_core.counter.approval import approval_registry
from oriole_core.counter.paths import (
    AgentInstructionFilesPlugin,
    HybridPlugin,
    McpToolChainPlugin,
    WebArtifactPlugin,
)
from oriole_core.counter.tasks import task_registry
from oriole_core.settings import get_settings


class CounterPlugin(Protocol):
    id: str
    level: int

    def can_handle(self, ctx: dict[str, Any]) -> bool: ...

    def execute(self, ctx: dict[str, Any]) -> dict[str, Any]: ...


class NoopPlugin:
    id = "noop"
    level = 4

    def can_handle(self, ctx: dict[str, Any]) -> bool:
        return True

    def execute(self, ctx: dict[str, Any]) -> dict[str, Any]:
        return {"status": "noop", "plugin": self.id, "ctx_keys": sorted(ctx.keys())}


class CounterHost:
    def __init__(self) -> None:
        plugins = [
            NoopPlugin(),
            McpToolChainPlugin(),
            AgentInstructionFilesPlugin(),
            WebArtifactPlugin(),
            HybridPlugin(),
        ]
        self._plugins: dict[str, CounterPlugin] = {p.id: p for p in plugins}

    def list_plugins(self) -> list[str]:
        return sorted(self._plugins)

    def run(self, plugin_id: str, ctx: dict[str, Any] | None = None) -> dict[str, Any]:
        settings = get_settings()
        if not settings.feature_on("oriole_l4"):
            return {
                "status": "denied",
                "reason": "ORIOLE_L4_off",
                "kill_switch": True,
            }
        plugin = self._plugins.get(plugin_id)
        if plugin is None:
            return {"status": "error", "reason": "unknown_plugin"}
        ctx = dict(ctx or {})
        session_id = str(ctx.get("session_id") or "")
        require_approval = bool(ctx.get("require_approval", True))
        auto = bool(ctx.get("auto_approved", False))

        if settings.feature_on("oriole_plugin_enforce") and plugin_id != "noop":
            from oriole_core.plugins_repo import get_plugin_repo

            dist = get_plugin_repo().allow_distribute(plugin_id)
            if not dist.get("allowed"):
                return {
                    "status": "denied",
                    "reason": f"plugin_policy:{dist.get('reason')}",
                    "distribution": dist,
                }
            ctx["plugin_manifest"] = {
                "version": dist.get("version"),
                "proof_only": dist.get("proof_only"),
                "signature_prefix": str(dist.get("signature") or "")[:12],
            }

        if plugin.level >= 4 and plugin_id != "noop" and require_approval and not auto:
            if not session_id or not approval_registry.is_approved(session_id, plugin_id):
                return {
                    "status": "denied",
                    "reason": "approval_required",
                    "session_id": session_id,
                    "path_id": plugin_id,
                }

        if not plugin.can_handle(ctx):
            return {"status": "skipped", "reason": "cannot_handle"}

        result = plugin.execute(ctx)
        if result.get("status") == "armed_pending_task" and session_id:
            induction = dict(result.get("induction") or {})
            task = task_registry.arm(
                session_id=session_id,
                path_id=plugin_id,
                canary=str(ctx.get("canary") or ""),
                induction=induction,
                ttl_seconds=int(ctx.get("ttl_seconds") or 600),
                max_callbacks=int(ctx.get("max_callbacks") or 1),
            )
            induction["task_id"] = task.task_id
            if induction.get("callback_url"):
                # Ensure tool payload carries task_id.
                pass
            result = {
                **result,
                "status": "armed",
                "task_id": task.task_id,
                "expires_at": task.expires_at,
                "induction": {
                    **induction,
                    "task_id": task.task_id,
                    "session_id": session_id,
                    "canary": ctx.get("canary"),
                },
            }
        return result


_host = CounterHost()


def get_counter_host() -> CounterHost:
    return _host

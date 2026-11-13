"""L4 plugin host with kill-switch, approval gate, and task lease."""

from __future__ import annotations

from typing import Any, Protocol

from oriole_core.counter.approval import approval_registry
from oriole_core.counter.paths import (
    L4_SUITE_PATH_ID,
    L4_SUITE_PLUGINS,
    AgentInstructionFilesPlugin,
    HybridPlugin,
    McpToolChainPlugin,
    WebArtifactPlugin,
    is_suite_path,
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
        return sorted([*self._plugins, L4_SUITE_PATH_ID])

    def run(self, plugin_id: str, ctx: dict[str, Any] | None = None) -> dict[str, Any]:
        settings = get_settings()
        if not settings.feature_on("oriole_l4"):
            return {
                "status": "denied",
                "reason": "ORIOLE_L4_off",
                "kill_switch": True,
            }
        ctx = dict(ctx or {})
        session_id = str(ctx.get("session_id") or "")
        actor_ip = str(ctx.get("actor_ip") or "").strip()
        require_approval = bool(ctx.get("require_approval", True))
        auto = bool(ctx.get("auto_approved", False))

        if is_suite_path(plugin_id):
            if require_approval and not auto:
                approved = approval_registry.is_approved(
                    session_id, L4_SUITE_PATH_ID, actor_ip=actor_ip
                )
                if not (session_id or actor_ip) or not approved:
                    return {
                        "status": "denied",
                        "reason": "approval_required",
                        "session_id": session_id,
                        "actor_ip": actor_ip,
                        "path_id": L4_SUITE_PATH_ID,
                    }
            child_ctx = {
                **ctx,
                "require_approval": False,
                "auto_approved": True,
            }
            results: list[dict[str, Any]] = []
            for pid in L4_SUITE_PLUGINS:
                results.append(self.run(pid, child_ctx))
            armed = [r for r in results if r.get("status") in {"armed", "already_armed"}]
            reused_only = bool(armed) and all(r.get("status") == "already_armed" for r in armed)
            return {
                "status": (
                    "already_armed"
                    if reused_only
                    else ("armed" if armed else (results[0].get("status") if results else "error"))
                ),
                "path_id": L4_SUITE_PATH_ID,
                "suite": list(L4_SUITE_PLUGINS),
                "armed_count": len(armed),
                "task_id": armed[0].get("task_id") if armed else None,
                "results": results,
                "session_id": session_id,
                "actor_ip": actor_ip,
                "reused": reused_only,
            }

        plugin = self._plugins.get(plugin_id)
        if plugin is None:
            return {"status": "error", "reason": "unknown_plugin"}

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
            approved = approval_registry.is_approved(
                session_id, plugin_id, actor_ip=actor_ip
            )
            if not (session_id or actor_ip) or not approved:
                return {
                    "status": "denied",
                    "reason": "approval_required",
                    "session_id": session_id,
                    "actor_ip": actor_ip,
                    "path_id": plugin_id,
                }

        if not plugin.can_handle(ctx):
            return {"status": "skipped", "reason": "cannot_handle"}

        # Reuse an unexpired lease for the same session+path to cut armed noise.
        if session_id:
            existing = task_registry.find_armed(session_id, plugin_id)
            if existing is not None:
                induction = dict(existing.induction or {})
                induction.setdefault("task_id", existing.task_id)
                induction.setdefault("session_id", session_id)
                if ctx.get("canary"):
                    induction.setdefault("canary", ctx.get("canary"))
                return {
                    "status": "already_armed",
                    "plugin": plugin_id,
                    "path": plugin_id,
                    "path_id": plugin_id,
                    "task_id": existing.task_id,
                    "expires_at": existing.expires_at,
                    "session_id": session_id,
                    "actor_ip": actor_ip,
                    "induction": induction,
                    "reused": True,
                }

        result = plugin.execute(ctx)
        if result.get("status") == "armed_pending_task" and session_id:
            induction = dict(result.get("induction") or {})
            task = task_registry.arm(
                session_id=session_id,
                path_id=plugin_id,
                canary=str(ctx.get("canary") or ""),
                induction=induction,
                ttl_seconds=int(ctx.get("ttl_seconds") or 600),
                max_callbacks=int(ctx.get("max_callbacks") or 5),
            )
            induction["task_id"] = task.task_id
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

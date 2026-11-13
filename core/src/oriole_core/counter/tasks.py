"""Armed L4 task lease registry (durable)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

from oriole_core.persist import get_db
from oriole_core.store import utc_now


@dataclass
class CounterTask:
    task_id: str
    session_id: str
    path_id: str
    canary: str
    status: str
    created_at: str
    expires_at: str
    max_callbacks: int = 5
    callback_count: int = 0
    last_callback: dict[str, Any] = field(default_factory=dict)
    induction: dict[str, Any] = field(default_factory=dict)


class TaskRegistry:
    def __init__(self) -> None:
        self._tasks: dict[str, CounterTask] = {}
        self.reload()

    def reload(self) -> None:
        self._tasks = {row["task_id"]: CounterTask(**row) for row in get_db().load_counter_tasks()}

    def _save(self, task: CounterTask) -> None:
        get_db().upsert_counter_task(asdict(task))

    def arm(
        self,
        session_id: str,
        path_id: str,
        canary: str,
        induction: dict[str, Any],
        ttl_seconds: int = 600,
        max_callbacks: int = 5,
    ) -> CounterTask:
        now = datetime.now(timezone.utc)
        task = CounterTask(
            task_id=str(uuid4()),
            session_id=session_id,
            path_id=path_id,
            canary=canary,
            status="armed",
            created_at=now.isoformat(),
            expires_at=(now + timedelta(seconds=ttl_seconds)).isoformat(),
            max_callbacks=max_callbacks,
            induction=induction,
        )
        self._tasks[task.task_id] = task
        self._save(task)
        return task

    def get(self, task_id: str) -> CounterTask | None:
        return self._tasks.get(task_id)

    def find_armed(self, session_id: str, path_id: str = "") -> CounterTask | None:
        """Reuse an unexpired armed/success lease for the same session (+ optional path)."""
        if not session_id:
            return None
        now = datetime.now(timezone.utc)
        path = (path_id or "").strip()
        candidates: list[CounterTask] = []
        for task in self._tasks.values():
            if task.session_id != session_id:
                continue
            if task.status not in {"armed", "success"}:
                continue
            if path and task.path_id != path:
                continue
            try:
                exp = datetime.fromisoformat(task.expires_at)
            except ValueError:
                continue
            if now > exp:
                continue
            if task.callback_count >= task.max_callbacks:
                continue
            candidates.append(task)
        if not candidates:
            return None
        candidates.sort(key=lambda t: t.created_at, reverse=True)
        return candidates[0]

    def callback(
        self,
        task_id: str,
        session_id: str,
        canary: str,
        payload: dict[str, Any],
    ) -> tuple[str, CounterTask | None]:
        task = self._tasks.get(task_id)
        if not task:
            return "task_not_found", None
        if task.session_id != session_id:
            return "session_mismatch", task
        if task.canary and canary and task.canary != canary:
            return "canary_mismatch", task
        if task.status == "revoked":
            return "revoked", task
        exp = datetime.fromisoformat(task.expires_at)
        if datetime.now(timezone.utc) > exp:
            task.status = "expired"
            self._save(task)
            return "expired", task
        if task.callback_count >= task.max_callbacks:
            return "max_callbacks", task
        task.callback_count += 1
        task.last_callback = {"ts": utc_now(), "payload": payload}
        task.status = "success"
        self._save(task)
        return "ok", task

    def list(self, session_id: str | None = None) -> list[CounterTask]:
        items = list(self._tasks.values())
        if session_id:
            items = [t for t in items if t.session_id == session_id]
        return items


task_registry = TaskRegistry()


def reset_task_registry() -> None:
    task_registry.reload()

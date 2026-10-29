"""Event bus: in-process always; optional Redis Stream when REDIS_URL set (P2-04)."""

from __future__ import annotations

import json
import threading
from collections import defaultdict, deque
from typing import Any, Callable
from uuid import uuid4

from oriole_core.settings import get_settings
from oriole_core.store import utc_now


Handler = Callable[[dict[str, Any]], None]


class InProcessBus:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._handlers: dict[str, list[Handler]] = defaultdict(list)
        self._recent: deque[dict[str, Any]] = deque(maxlen=200)
        self.backend = "memory"

    def subscribe(self, topic: str, handler: Handler) -> None:
        with self._lock:
            self._handlers[topic].append(handler)

    def publish(self, topic: str, payload: dict[str, Any]) -> dict[str, Any]:
        envelope = {
            "id": str(uuid4()),
            "ts": utc_now(),
            "topic": topic,
            "payload": payload,
            "backend": self.backend,
        }
        with self._lock:
            self._recent.append(envelope)
            handlers = list(self._handlers.get(topic, [])) + list(self._handlers.get("*", []))
        for h in handlers:
            try:
                h(envelope)
            except Exception:  # noqa: BLE001
                pass
        return envelope

    def recent(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = list(self._recent)[-limit:]
        return list(reversed(rows))


class RedisStreamBus(InProcessBus):
    """Best-effort Redis Streams publisher; still fans out locally."""

    def __init__(self, url: str, stream: str = "oriole.events") -> None:
        super().__init__()
        self.backend = "redis"
        self._url = url
        self._stream = stream
        self._redis = None
        self._err = ""
        try:
            import redis  # type: ignore

            self._redis = redis.Redis.from_url(url, decode_responses=True)
            self._redis.ping()
        except Exception as exc:  # noqa: BLE001
            self._err = str(exc)[:160]
            self.backend = f"memory(fallback:{self._err})"
            self._redis = None

    def publish(self, topic: str, payload: dict[str, Any]) -> dict[str, Any]:
        envelope = super().publish(topic, payload)
        if self._redis is None:
            return envelope
        try:
            self._redis.xadd(
                self._stream,
                {"topic": topic, "body": json.dumps(envelope, ensure_ascii=False)},
                maxlen=5000,
                approximate=True,
            )
        except Exception as exc:  # noqa: BLE001
            envelope["redis_error"] = str(exc)[:120]
        return envelope


_bus: InProcessBus | None = None


def get_bus() -> InProcessBus:
    global _bus
    if _bus is None:
        settings = get_settings()
        url = (settings.redis_url or "").strip()
        if url:
            _bus = RedisStreamBus(url, stream=settings.redis_stream)
        else:
            _bus = InProcessBus()
    return _bus


def reset_bus() -> None:
    global _bus
    _bus = None

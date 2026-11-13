"""Background due-monitor loop for asset intel (management plane)."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from oriole_core.settings import get_settings

logger = logging.getLogger("oriole.intel.scheduler")

_task: asyncio.Task[Any] | None = None
_stop = asyncio.Event()


async def _loop() -> None:
    settings = get_settings()
    tick = max(15, int(settings.intel_scheduler_tick_seconds or 60))
    while not _stop.is_set():
        try:
            if settings.feature_on("oriole_intel_scheduler"):
                from oriole_core.intel.monitor import get_intel_monitor

                due = get_intel_monitor().due()
                if due:
                    result = get_intel_monitor().run_once()
                    logger.info("intel_scheduler_ran", extra={"ran": result.get("ran")})
            if settings.feature_on("intel_pipeline_scheduler"):
                from oriole_core.intel.hosts import get_host_service

                pipe = get_host_service().run_due_pipeline(limit=10)
                if pipe.get("ran"):
                    logger.info("intel_pipeline_ran", extra={"ran": pipe.get("ran")})
        except Exception:  # noqa: BLE001
            logger.exception("intel_scheduler_tick_failed")
        try:
            await asyncio.wait_for(_stop.wait(), timeout=tick)
        except asyncio.TimeoutError:
            continue


def start_intel_scheduler() -> None:
    global _task
    settings = get_settings()
    if not settings.feature_on("oriole_intel_scheduler"):
        return
    if _task and not _task.done():
        return
    _stop.clear()
    _task = asyncio.create_task(_loop(), name="oriole-intel-scheduler")


async def stop_intel_scheduler() -> None:
    global _task
    _stop.set()
    if _task:
        try:
            await asyncio.wait_for(_task, timeout=5)
        except (asyncio.TimeoutError, asyncio.CancelledError):
            _task.cancel()
        _task = None

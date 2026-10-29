"""SIEM / webhook egress (management-plane configured)."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any
from uuid import uuid4

from oriole_core.settings import get_settings
from oriole_core.store import utc_now

DEFAULT_EMIT_TYPES = frozenset(
    {
        "tripwire_hit",
        "ssrf_canary",
        "ssh_login",
        "l3_enroll",
        "l4_armed",
        "l4_success",
        "workspace_disclosure",
        "persona_turn",
    }
)


@dataclass
class SiemDelivery:
    id: str
    ts: str
    url: str
    event_type: str
    status: str  # queued|ok|error|skipped
    detail: str = ""


class SiemEmitter:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._recent: list[SiemDelivery] = []

    def emit_event(self, event: dict[str, Any]) -> SiemDelivery | None:
        settings = get_settings()
        url = (settings.siem_webhook_url or "").strip()
        if not url:
            return None
        et = str(event.get("type") or "")
        allow = set(
            x.strip()
            for x in (settings.siem_event_types or ",".join(DEFAULT_EMIT_TYPES)).split(",")
            if x.strip()
        )
        if et and allow and et not in allow:
            rec = SiemDelivery(
                id=str(uuid4()),
                ts=utc_now(),
                url=url,
                event_type=et,
                status="skipped",
                detail="type_filtered",
            )
            self._push(rec)
            return rec

        payload = {
            "source": "oriole-strike",
            "schema_version": "oriole-siem-1",
            "ts": utc_now(),
            "event": event,
        }
        rec = SiemDelivery(
            id=str(uuid4()),
            ts=utc_now(),
            url=url,
            event_type=et or "unknown",
            status="queued",
        )
        self._push(rec)
        if settings.siem_sync:
            self._deliver(rec, payload)
        else:
            threading.Thread(target=self._deliver, args=(rec, payload), daemon=True).start()
        return rec

    def recent(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = list(self._recent)[-limit:]
        return [
            {
                "id": r.id,
                "ts": r.ts,
                "url": r.url,
                "event_type": r.event_type,
                "status": r.status,
                "detail": r.detail,
            }
            for r in reversed(rows)
        ]

    def _push(self, rec: SiemDelivery) -> None:
        with self._lock:
            self._recent.append(rec)
            if len(self._recent) > 200:
                self._recent = self._recent[-200:]

    def _deliver(self, rec: SiemDelivery, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            rec.url,
            data=body,
            headers={"Content-Type": "application/json", "User-Agent": "oriole-strike-siem/1"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                rec.status = "ok" if 200 <= resp.status < 300 else "error"
                rec.detail = f"http_{resp.status}"
        except urllib.error.HTTPError as exc:
            rec.status = "error"
            rec.detail = f"http_{exc.code}"
        except Exception as exc:  # noqa: BLE001 — edge egress must not crash core
            rec.status = "error"
            rec.detail = str(exc)[:160]


_siem = SiemEmitter()


def get_siem() -> SiemEmitter:
    return _siem

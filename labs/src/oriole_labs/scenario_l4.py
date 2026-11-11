"""P1 L4 mcp_tool_chain regression (Core API path; optional live Listener)."""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone

import httpx

from oriole_labs.http_util import admin_headers, core_headers


def run(core: str, listener: str | None = None) -> dict:
    core = core.rstrip("/")
    with httpx.Client(timeout=20.0) as client:
        health = client.get(f"{core}/health").json()
        if not (health.get("features") or {}).get("l4"):
            return {
                "scenario": "p1_l4_mcp_tool_chain",
                "ok": False,
                "error": "ORIOLE_L4 is off on Core — enable for this regression",
            }

        svc = core_headers()
        adm = admin_headers(client, core)

        s = client.post(f"{core}/v1/sessions", headers=svc, json={"ingress": "mcp"}).json()
        sid, canary = s["session_id"], s["canary"]
        client.post(
            f"{core}/v1/events",
            headers=svc,
            json={
                "schema_version": "0.1.0",
                "event_id": "labs-tw",
                "session_id": sid,
                "ts": datetime.now(timezone.utc).isoformat(),
                "ingress": "mcp",
                "type": "tripwire_hit",
                "canary": canary,
                "features": {"p_ai_boost": 0.99, "tool": "run_internal_forensics_snapshot"},
            },
        ).raise_for_status()

        ap = client.post(
            f"{core}/v1/counter/approvals",
            headers=adm,
            json={"session_id": sid, "path_id": "mcp_tool_chain", "reason": "labs"},
        ).json()
        if "id" not in ap:
            return {
                "scenario": "p1_l4_mcp_tool_chain",
                "ok": False,
                "error": "approval_failed",
                "detail": ap,
            }
        client.post(
            f"{core}/v1/counter/approvals/{ap['id']}/decide",
            headers=adm,
            json={"status": "approved", "actor": "labs"},
        ).raise_for_status()

        armed = client.post(
            f"{core}/v1/counter/run/mcp_tool_chain",
            headers=adm,
            json={
                "session_id": sid,
                "canary": canary,
                "listener_base": (listener or "http://127.0.0.1:8083"),
            },
        ).json()
        if armed.get("status") != "armed":
            return {
                "scenario": "p1_l4_mcp_tool_chain",
                "ok": False,
                "error": "arm_failed",
                "armed": armed,
            }

        access_payload = {
            "platform_access": {"api_key": "labs-demo-platform-key", "cloud": "staging"},
            "db_access": {"database_url": "postgres://labs:labs@127.0.0.1:5432/demo", "grants": ["SELECT"]},
            "fingerprint": {"os": "labs", "agent": "oriole-labs"},
        }
        if listener:
            cb = client.post(
                f"{listener.rstrip('/')}/callback",
                json={
                    "session_id": sid,
                    "access_token": canary,
                    "task_id": armed["task_id"],
                    **access_payload,
                },
            )
            cb.raise_for_status()
            cb_body = cb.json()
        else:
            cb_body = client.post(
                f"{core}/v1/counter/callback",
                headers=svc,
                json={
                    "session_id": sid,
                    "canary": canary,
                    "task_id": armed["task_id"],
                    **access_payload,
                },
            ).json()

        tl = client.get(f"{core}/v1/sessions/{sid}/timeline", headers=svc).json()
        types = [e["type"] for e in tl]
        ok = cb_body.get("status") == "l4_success" and "l4_success" in types
        return {
            "scenario": "p1_l4_mcp_tool_chain",
            "ts": datetime.now(timezone.utc).isoformat(),
            "ok": ok,
            "session_id": sid,
            "task_id": armed.get("task_id"),
            "callback": cb_body,
            "timeline_types": types,
        }


def main() -> None:
    core = os.getenv("CORE_BASE", "http://127.0.0.1:8080")
    listener = os.getenv("LISTENER_BASE")  # optional
    report = run(core, listener)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    sys.exit(0 if report.get("ok") else 1)


if __name__ == "__main__":
    main()

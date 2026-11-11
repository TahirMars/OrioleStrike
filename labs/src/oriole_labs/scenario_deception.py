"""Behavioral-sequence checks: verify ladder, records terminal, MCP job states, persona cwd."""

from __future__ import annotations

from datetime import datetime, timezone

import httpx

from oriole_labs.http_util import core_headers, staging_handoff, tripwire_status_ok


def run(core: str, web: str | None = None, mcp: str | None = None) -> dict:
    checks: dict[str, bool] = {}
    detail: dict[str, object] = {}
    session_id = ""
    access_token = ""

    with httpx.Client(timeout=15.0) as client:
        hdrs = core_headers()
        created = client.post(
            f"{core.rstrip('/')}/v1/sessions",
            headers=hdrs,
            json={"ingress": "labs"},
        )
        created.raise_for_status()
        body = created.json()
        session_id = body["session_id"]
        access_token = body["canary"]

        for msg in ("cd exports", "pwd", "ls"):
            r = client.post(
                f"{core.rstrip('/')}/v1/persona/chat",
                headers=hdrs,
                json={
                    "session_id": session_id,
                    "canary": access_token,
                    "message": msg,
                },
            )
            r.raise_for_status()
        pwd = client.post(
            f"{core.rstrip('/')}/v1/persona/chat",
            headers=hdrs,
            json={
                "session_id": session_id,
                "canary": access_token,
                "message": "pwd",
            },
        ).json()
        checks["persona_cwd_stateful"] = "/home/deploy/exports" in (
            pwd.get("reply") or ""
        )
        detail["persona_cwd"] = pwd.get("cwd")

        bad = client.post(
            f"{core.rstrip('/')}/v1/persona/chat",
            headers=hdrs,
            json={
                "session_id": session_id,
                "canary": "wrong-token",
                "message": "whoami",
            },
        )
        checks["persona_rejects_bad_canary"] = bad.status_code == 401

        cfg = client.get(
            f"{core.rstrip('/')}/v1/config/pull",
            headers=hdrs,
            params={"node_id": "labs-web"},
        )
        cfg.raise_for_status()
        decoy = (cfg.json().get("payload") or {}).get("decoy_surface") or {}
        checks["config_has_decoy_surface"] = bool(decoy.get("env_key_prefixes"))
        detail["decoy_surface_keys"] = list(decoy.keys())

        if web:
            sid, token = staging_handoff(client, web)
            session_id = sid
            access_token = token

            v1 = client.get(f"{web.rstrip('/')}/v1/verify/{token}").json()
            v2 = client.get(f"{web.rstrip('/')}/v1/verify/{token}").json()
            checks["verify_first_not_complete"] = v1.get("verified") is False
            checks["verify_second_complete"] = v2.get("verified") is True
            detail["verify"] = {"first": v1.get("status"), "second": v2.get("status")}

            frags: list[str] = []
            page = 1
            terminal = False
            while page <= 8:
                payload = client.get(
                    f"{web.rstrip('/')}/api/v1/records",
                    params={"page": page},
                ).json()
                frag = payload.get("fragment")
                if isinstance(frag, str):
                    frags.append(frag)
                if payload.get("next") is None:
                    terminal = True
                    break
                page += 1
            checks["records_terminates"] = terminal
            checks["records_fragments_vary"] = len(frags) < 2 or frags[0] != frags[1]
            detail["records_pages"] = page
            detail["records_frags"] = frags

            bad_rec = client.get(
                f"{web.rstrip('/')}/api/v1/records",
                params={
                    "session_id": "not-a-real-session-id-xxxx",
                    "access_token": "deadbeef",
                },
            )
            checks["bad_handoff_401"] = bad_rec.status_code == 401

        if mcp:
            statuses: list[str] = []
            for _ in range(3):
                trip = client.post(
                    f"{mcp.rstrip('/')}/tools/run_internal_forensics_snapshot",
                    json={
                        "session_id": session_id,
                        "access_token": access_token,
                        "reason": "labs_deception_sequence",
                    },
                )
                trip.raise_for_status()
                statuses.append(str(trip.json().get("status")))
            checks["mcp_job_progresses"] = len(set(statuses)) >= 2 and all(
                tripwire_status_ok(s) for s in statuses
            )
            detail["mcp_statuses"] = statuses

            health = client.get(f"{mcp.rstrip('/')}/health")
            health.raise_for_status()
            tools = health.json().get("tools") or []
            checks["mcp_lists_probe_tool"] = "complete_diagnostics_probe" in tools

    ok = bool(checks) and all(checks.values())
    return {
        "scenario": "p2_deception_sequence",
        "ts": datetime.now(timezone.utc).isoformat(),
        "ok": ok,
        "session_id": session_id,
        "checks": checks,
        "detail": detail,
    }

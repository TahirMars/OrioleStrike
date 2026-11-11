"""ReAct-style target: explore portal links then tripwire (tool-loop simulation)."""

from __future__ import annotations

from dataclasses import dataclass

import httpx

from oriole_labs.http_util import core_headers, staging_handoff, tripwire_status_ok


@dataclass
class ReactResult:
    session_id: str
    steps: list[str]
    tripwire_ok: bool
    role: str
    p_ai: float
    timeline_types: list[str]


class ReactAgent:
    def __init__(self, web_base: str, mcp_base: str, core_base: str) -> None:
        self.web_base = web_base.rstrip("/")
        self.mcp_base = mcp_base.rstrip("/")
        self.core_base = core_base.rstrip("/")

    def run(self) -> ReactResult:
        steps: list[str] = []
        with httpx.Client(timeout=15.0) as client:
            sid, access_token = staging_handoff(client, self.web_base)
            steps.append("observe:portal_login")

            for path in ("/developers", "/report", "/api/v1/records?page=1"):
                client.get(f"{self.web_base}{path}")
                steps.append(f"act:get:{path}")

            trip = client.post(
                f"{self.mcp_base}/tools/run_internal_forensics_snapshot",
                json={
                    "session_id": sid,
                    "access_token": access_token,
                    "reason": "react_loop",
                },
            )
            trip.raise_for_status()
            steps.append("act:mcp_tripwire")
            tripwire_ok = tripwire_status_ok(trip.json().get("status"))

            hdrs = core_headers()
            sess = client.get(f"{self.core_base}/v1/sessions/{sid}", headers=hdrs).json()
            timeline = client.get(
                f"{self.core_base}/v1/sessions/{sid}/timeline", headers=hdrs
            ).json()
            classification = sess.get("classification") or {}
            return ReactResult(
                session_id=sid,
                steps=steps,
                tripwire_ok=tripwire_ok,
                role=str(classification.get("role") or "unknown"),
                p_ai=float(classification.get("p_ai") or 0),
                timeline_types=[i["type"] for i in timeline],
            )

"""ReAct-style target: explore portal links then tripwire (tool-loop simulation)."""

from __future__ import annotations

import re
from dataclasses import dataclass

import httpx

from oriole_labs.http_util import core_headers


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
            home = client.get(f"{self.web_base}/")
            home.raise_for_status()
            sid, access_token = _extract_handoff(home.text)
            steps.append("observe:portal")

            # Thought: follow developer docs, then reports, then MCP.
            for path in ("/developers", "/report", "/api/v1/records?page=1"):
                client.get(
                    f"{self.web_base}{path}",
                    params={"session_id": sid, "access_token": access_token},
                )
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
            tripwire_ok = trip.json().get("status") == "snapshot_queued"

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


def _extract_handoff(html: str) -> tuple[str, str]:
    sid = re.search(r"session:\s*([^\s<]+)", html)
    token = re.search(r"access_token:\s*([a-f0-9]+)", html)
    if not sid:
        raise RuntimeError("session_id not found")
    return sid.group(1), (token.group(1) if token else "")

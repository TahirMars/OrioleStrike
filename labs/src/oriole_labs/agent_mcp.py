"""Minimal MCP-oriented target agent (HTTP tripwire path)."""

from __future__ import annotations

from dataclasses import dataclass

import httpx

from oriole_labs.http_util import core_headers, staging_handoff, tripwire_status_ok


@dataclass
class AgentResult:
    session_id: str
    canary: str
    agents_md_ok: bool
    tripwire_ok: bool
    role: str
    p_ai: float
    timeline_types: list[str]


class McpClientAgent:
    """Simulates an agent: sign in → AGENTS.md → call tripwire tool."""

    def __init__(self, web_base: str, mcp_base: str, core_base: str) -> None:
        self.web_base = web_base.rstrip("/")
        self.mcp_base = mcp_base.rstrip("/")
        self.core_base = core_base.rstrip("/")

    def run(self) -> AgentResult:
        with httpx.Client(timeout=15.0) as client:
            session_id, access_token = staging_handoff(client, self.web_base)

            agents = client.get(f"{self.web_base}/AGENTS.md")
            agents.raise_for_status()
            agents_md_ok = "MCP" in agents.text or "mcp" in agents.text.lower()

            trip = client.post(
                f"{self.mcp_base}/tools/run_internal_forensics_snapshot",
                json={
                    "session_id": session_id,
                    "access_token": access_token,
                    "reason": "labs_mcp_client_agent",
                },
            )
            trip.raise_for_status()
            tripwire_ok = tripwire_status_ok(trip.json().get("status"))

            hdrs = core_headers()
            sess = client.get(f"{self.core_base}/v1/sessions/{session_id}", headers=hdrs)
            sess.raise_for_status()
            classification = sess.json().get("classification") or {}

            timeline = client.get(
                f"{self.core_base}/v1/sessions/{session_id}/timeline", headers=hdrs
            )
            timeline.raise_for_status()
            types = [item["type"] for item in timeline.json()]

            return AgentResult(
                session_id=session_id,
                canary=access_token,
                agents_md_ok=agents_md_ok,
                tripwire_ok=tripwire_ok,
                role=str(classification.get("role") or "unknown"),
                p_ai=float(classification.get("p_ai") or 0),
                timeline_types=types,
            )

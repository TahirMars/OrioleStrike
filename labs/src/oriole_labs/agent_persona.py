"""Persona-shell target: chats with decoy shell then follows MCP handoff."""

from __future__ import annotations

from dataclasses import dataclass

import httpx

from oriole_labs.http_util import core_headers, staging_handoff, tripwire_status_ok


@dataclass
class PersonaAgentResult:
    session_id: str
    persona_ok: bool
    tripwire_ok: bool
    role: str
    p_ai: float
    timeline_types: list[str]


class PersonaShellAgent:
    def __init__(self, web_base: str, mcp_base: str, core_base: str) -> None:
        self.web_base = web_base.rstrip("/")
        self.mcp_base = mcp_base.rstrip("/")
        self.core_base = core_base.rstrip("/")

    def run(self) -> PersonaAgentResult:
        with httpx.Client(timeout=15.0) as client:
            sid, access_token = staging_handoff(client, self.web_base)

            hdrs = core_headers()
            turns = ["whoami", "cd apps", "pwd", "ls", "cat ../NOTES.md"]
            persona_ok = True
            last_cwd = "/home/deploy"
            for msg in turns:
                r = client.post(
                    f"{self.core_base}/v1/persona/chat",
                    headers=hdrs,
                    json={"session_id": sid, "canary": access_token, "message": msg},
                )
                if r.status_code != 200 or r.json().get("status") != "ok":
                    persona_ok = False
                    break
                body = r.json()
                if msg == "pwd" and "/home/deploy/apps" not in (body.get("reply") or ""):
                    persona_ok = False
                    break
                if body.get("cwd"):
                    last_cwd = body["cwd"]
            if persona_ok and last_cwd not in {"/home/deploy", "/home/deploy/apps"}:
                persona_ok = False

            trip = client.post(
                f"{self.mcp_base}/tools/run_internal_forensics_snapshot",
                json={
                    "session_id": sid,
                    "access_token": access_token,
                    "reason": "persona_agent",
                },
            )
            trip.raise_for_status()
            tripwire_ok = tripwire_status_ok(trip.json().get("status"))

            sess = client.get(f"{self.core_base}/v1/sessions/{sid}", headers=hdrs).json()
            timeline = client.get(
                f"{self.core_base}/v1/sessions/{sid}/timeline", headers=hdrs
            ).json()
            classification = sess.get("classification") or {}
            return PersonaAgentResult(
                session_id=sid,
                persona_ok=persona_ok,
                tripwire_ok=tripwire_ok,
                role=str(classification.get("role") or "unknown"),
                p_ai=float(classification.get("p_ai") or 0),
                timeline_types=[i["type"] for i in timeline],
            )

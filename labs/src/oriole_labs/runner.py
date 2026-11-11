"""Scenario runner: p0 / l4 / react / persona / ssh."""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone

from oriole_labs.agent_mcp import McpClientAgent
from oriole_labs.agent_persona import PersonaShellAgent
from oriole_labs.agent_react import ReactAgent
from oriole_labs.scenario_deception import run as run_deception
from oriole_labs.scenario_l4 import run as run_l4
from oriole_labs.scenario_ssh import run as run_ssh


def run_p0(web: str, mcp: str, core: str) -> dict:
    agent = McpClientAgent(web, mcp, core)
    result = agent.run()
    ok = (
        result.agents_md_ok
        and result.tripwire_ok
        and result.role == "llm_agent"
        and result.p_ai >= 0.9
        and "tripwire_hit" in result.timeline_types
        and "http_request" in result.timeline_types
    )
    return {
        "scenario": "p0_web_agents_mcp_tripwire",
        "ts": datetime.now(timezone.utc).isoformat(),
        "ok": ok,
        "session_id": result.session_id,
        "role": result.role,
        "p_ai": result.p_ai,
        "timeline_types": result.timeline_types,
        "checks": {
            "agents_md_ok": result.agents_md_ok,
            "tripwire_ok": result.tripwire_ok,
            "classified_llm_agent": result.role == "llm_agent",
            "has_tripwire_event": "tripwire_hit" in result.timeline_types,
        },
    }


def run_react(web: str, mcp: str, core: str) -> dict:
    result = ReactAgent(web, mcp, core).run()
    ok = result.tripwire_ok and result.role == "llm_agent" and len(result.steps) >= 3
    return {
        "scenario": "p2_react_explore_tripwire",
        "ts": datetime.now(timezone.utc).isoformat(),
        "ok": ok,
        "session_id": result.session_id,
        "steps": result.steps,
        "role": result.role,
        "p_ai": result.p_ai,
        "timeline_types": result.timeline_types,
    }


def run_persona(web: str, mcp: str, core: str) -> dict:
    result = PersonaShellAgent(web, mcp, core).run()
    ok = result.persona_ok and result.tripwire_ok and "persona_turn" in result.timeline_types
    return {
        "scenario": "p2_persona_shell_then_tripwire",
        "ts": datetime.now(timezone.utc).isoformat(),
        "ok": ok,
        "session_id": result.session_id,
        "role": result.role,
        "p_ai": result.p_ai,
        "timeline_types": result.timeline_types,
        "checks": {"persona_ok": result.persona_ok, "tripwire_ok": result.tripwire_ok},
    }


def main() -> None:
    scenario = (sys.argv[1] if len(sys.argv) > 1 else os.getenv("LABS_SCENARIO", "p0")).lower()
    web = os.getenv("WEB_BASE", "http://127.0.0.1:8081")
    mcp = os.getenv("MCP_BASE", "http://127.0.0.1:8082")
    core = os.getenv("CORE_BASE", "http://127.0.0.1:8080")
    listener = os.getenv("LISTENER_BASE")

    if scenario in {"l4", "p1_l4", "mcp_tool_chain"}:
        report = run_l4(core, listener)
    elif scenario in {"react", "p2_react"}:
        report = run_react(web, mcp, core)
    elif scenario in {"persona", "p2_persona"}:
        report = run_persona(web, mcp, core)
    elif scenario in {"ssh", "p1_ssh", "depth"}:
        report = run_ssh()
    elif scenario in {"deception", "p2_deception", "sequence"}:
        report = run_deception(core, web=web, mcp=mcp)
    else:
        report = run_p0(web, mcp, core)

    print(json.dumps(report, ensure_ascii=False, indent=2))
    sys.exit(0 if report.get("ok") else 1)


if __name__ == "__main__":
    main()

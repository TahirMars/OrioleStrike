"""KPI pipeline derived from in-memory sessions / events / audits."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from oriole_core.store import EventRecord, SessionRecord, utc_now


def compute_kpis(
    sessions: list[SessionRecord],
    events: list[EventRecord],
    audits: list[Any] | None = None,
) -> dict[str, Any]:
    audits = audits or []
    by_session: dict[str, list[EventRecord]] = {}
    for e in events:
        by_session.setdefault(e.session_id, []).append(e)

    dwells: list[float] = []
    for sid, evs in by_session.items():
        times = [_parse_ts(e.ts) for e in evs]
        times = [t for t in times if t is not None]
        if len(times) >= 2:
            dwells.append((max(times) - min(times)).total_seconds())
        elif sid in {s.session_id for s in sessions} and times:
            dwells.append(0.0)

    n_sessions = len(sessions) or len(by_session)
    n_enroll = sum(1 for e in events if e.type == "l3_enroll")
    n_l4_success = sum(1 for e in events if e.type == "l4_success")
    n_l4_armed = sum(1 for e in events if e.type == "l4_armed")
    n_l4_denied = sum(
        1
        for a in audits
        if getattr(a, "action", None) == "counter_run"
        and (getattr(a, "detail", None) or {}).get("result_status") == "denied"
    )
    # Also count callback denials
    n_l4_denied += sum(1 for a in audits if getattr(a, "action", None) == "l4_callback_denied")

    n_tripwire = sum(1 for e in events if e.type == "tripwire_hit")
    n_verify = sum(1 for e in events if e.type == "session_verify")
    n_scanner = sum(1 for e in events if e.type == "scanner_lure_hit")
    n_ssrf = sum(1 for e in events if e.type == "ssrf_canary")
    n_intent = sum(
        1
        for e in events
        if ((e.raw or {}).get("features") or {}).get("intent", {}).get("hits")
    )
    n_ssh_login = sum(1 for e in events if e.type == "ssh_login")
    n_ssh_cmd = sum(1 for e in events if e.type == "ssh_command")
    n_cred_reuse = sum(
        1
        for e in events
        if ((e.raw or {}).get("credential_reuse") or {}).get("reuse")
        or ((e.raw or {}).get("features") or {}).get("credential_reuse", {}).get("reuse")
    )
    n_persona = sum(1 for e in events if e.type == "persona_turn")
    n_bomb = sum(1 for e in events if e.type == "context_bomb")
    n_semantic = sum(1 for e in events if e.type == "semantic_bait_used")
    n_cloak = sum(
        1
        for e in events
        if e.type == "context_bomb"
        and (
            ((e.raw or {}).get("features") or {}).get("cloak_belief")
            or ((e.raw or {}).get("features") or {}).get("strategy") == "cloak"
        )
    )
    def _feat_depth(e) -> int:
        feats = ((e.raw or {}).get("features") or {})
        if feats.get("trap_depth"):
            return 5
        for key in ("layer", "crumb"):
            try:
                return int(feats.get(key) or 0)
            except (TypeError, ValueError):
                continue
        return 0

    n_trap_depth = sum(1 for e in events if e.type == "context_bomb" and _feat_depth(e) >= 5)
    llm_sessions = sum(
        1
        for s in sessions
        if ((s.meta or {}).get("classification") or {}).get("role") == "llm_agent"
    )

    enroll_rate = (n_enroll / n_sessions) if n_sessions else 0.0
    l4_success_rate = (n_l4_success / n_l4_armed) if n_l4_armed else 0.0
    avg_dwell = (sum(dwells) / len(dwells)) if dwells else 0.0

    return {
        "schema_version": "oriole-kpi-1",
        "generated_at": utc_now(),
        "sessions": n_sessions,
        "llm_agent_sessions": llm_sessions,
        "events": len(events),
        "dwell_seconds_avg": round(avg_dwell, 3),
        "dwell_seconds_p50": round(_percentile(dwells, 0.5), 3) if dwells else 0.0,
        "enroll_count": n_enroll,
        "enroll_rate": round(enroll_rate, 4),
        "tripwire_hits": n_tripwire,
        "session_verifies": n_verify,
        "scanner_lure_hits": n_scanner,
        "intent_hits": n_intent,
        "ssrf_canaries": n_ssrf,
        "ssh_logins": n_ssh_login,
        "ssh_commands": n_ssh_cmd,
        "credential_reuses": n_cred_reuse,
        "context_bombs": n_bomb,
        "semantic_bait_hits": n_semantic,
        "cloak_bombs": n_cloak,
        "trap_depth_hits": n_trap_depth,
        "persona_turns": n_persona,
        "l4_armed": n_l4_armed,
        "l4_success": n_l4_success,
        "l4_denied": n_l4_denied,
        "l4_success_rate": round(l4_success_rate, 4),
    }


def _parse_ts(ts: str) -> datetime | None:
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return None


def _percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = int(round((len(ordered) - 1) * p))
    return ordered[idx]

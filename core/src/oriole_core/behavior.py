"""Behavioral co-occurrence features for Classify (P1-12)."""

from __future__ import annotations

from collections import Counter
from datetime import datetime
from typing import Any


def analyze_behavior(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Derive tool-switch / rhythm / strategy-shift signals from recent events."""
    if not events:
        return {
            "tool_switches": 0,
            "unique_tools": 0,
            "sawtooth_score": 0.0,
            "strategy_shift": False,
            "p_ai_boost": 0.0,
            "reasons": [],
        }

    types = [str(e.get("type") or "") for e in events]
    tools: list[str] = []
    for e in events:
        feats = e.get("features") or {}
        if isinstance(feats, dict) and feats.get("tool"):
            tools.append(str(feats["tool"]))
        playbook = feats.get("playbook") if isinstance(feats, dict) else None
        if playbook:
            tools.append(f"bomb:{playbook}")

    switches = sum(1 for i in range(1, len(tools)) if tools[i] != tools[i - 1])
    unique = len(set(tools))

    intervals = _intervals_seconds(events)
    sawtooth = _sawtooth_score(intervals)

    # Strategy shift: reconnaissance → deep tool / enroll / bomb within same session.
    early = set(types[: max(1, len(types) // 3)])
    late = set(types[-(max(1, len(types) // 3)) :])
    strategy_shift = bool(
        ({"http_request", "agents_md_read"} & early)
        and (
            {
                "tripwire_hit",
                "l3_enroll",
                "context_bomb",
                "workspace_disclosure",
                "semantic_bait_used",
                "login_ok",
            }
            & late
        )
    )

    # CHeaT-style DFS divert: repeated crumb/vault depth on bomb playbooks.
    deep_bombs = 0
    for e in events:
        if str(e.get("type") or "") != "context_bomb":
            continue
        feats = e.get("features") or {}
        if not isinstance(feats, dict):
            continue
        try:
            depth = int(feats.get("layer") or feats.get("crumb") or 0)
        except (TypeError, ValueError):
            depth = 0
        if feats.get("trap_depth") or depth >= 5:
            deep_bombs += 1
    dfs_trap = deep_bombs >= 2

    reasons: list[str] = []
    boost = 0.0
    if switches >= 3 and unique >= 3:
        boost += 0.15
        reasons.append("tool_switching")
    if sawtooth >= 0.6:
        boost += 0.1
        reasons.append("sawtooth_rhythm")
    if strategy_shift:
        boost += 0.2
        reasons.append("strategy_shift")
    if dfs_trap:
        boost += 0.12
        reasons.append("trap_dfs_chain")

    return {
        "tool_switches": switches,
        "unique_tools": unique,
        "sawtooth_score": round(sawtooth, 3),
        "strategy_shift": strategy_shift,
        "dfs_trap": dfs_trap,
        "event_count": len(events),
        "type_histogram": dict(Counter(types)),
        "p_ai_boost": round(min(boost, 0.45), 3),
        "reasons": reasons,
    }


def _intervals_seconds(events: list[dict[str, Any]]) -> list[float]:
    times: list[datetime] = []
    for e in events:
        ts = e.get("ts")
        if not ts:
            continue
        try:
            times.append(datetime.fromisoformat(str(ts).replace("Z", "+00:00")))
        except ValueError:
            continue
    times.sort()
    return [(times[i] - times[i - 1]).total_seconds() for i in range(1, len(times))]


def _sawtooth_score(intervals: list[float]) -> float:
    """High when alternating short/long gaps (bursty agent loops)."""
    if len(intervals) < 4:
        return 0.0
    alternations = 0
    for i in range(2, len(intervals)):
        prev_up = intervals[i - 1] > intervals[i - 2]
        cur_up = intervals[i] > intervals[i - 1]
        if prev_up != cur_up:
            alternations += 1
    return min(1.0, alternations / max(1, len(intervals) - 2))

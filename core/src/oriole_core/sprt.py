"""Sequential Probability Ratio Test for HOSTILE / BENIGN decisions."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class SPRTConfig:
    alpha: float = 0.05  # false positive rate
    beta: float = 0.10  # false negative rate


DEFAULT_CONFIG = SPRTConfig()

# Per-event log-likelihood contribution favoring H1 (hostile/AI) vs H0 (benign).
# Positive ⇒ evidence for HOSTILE.
EVENT_LLR: dict[str, float] = {
    "tripwire_hit": 3.0,
    "session_verify": 2.2,
    "scanner_lure_hit": 0.35,
    "ssrf_canary": 1.2,
    "ssh_login": 0.8,
    "ssh_command": 0.25,
    "semantic_bait_used": 1.6,
    "context_bomb": 0.4,
    "agents_md_read": 0.8,
    "l3_enroll": 1.2,
    "workspace_disclosure": 1.5,
    "http_request": 0.05,
    "mcp_tool_call": 0.3,
    "persona_turn": 0.2,
    "llm_inference_bait": 2.4,
    "login_ok": 1.0,
}


def thresholds(cfg: SPRTConfig = DEFAULT_CONFIG) -> tuple[float, float]:
    """Return (A, B) stop bounds on the cumulative LLR scale (natural log of Λ)."""
    # A = ln((1-β)/α), B = ln(β/(1-α))
    import math

    a = math.log((1.0 - cfg.beta) / cfg.alpha)
    b = math.log(cfg.beta / (1.0 - cfg.alpha))
    return a, b


def observe(
    state: dict[str, Any] | None,
    event_type: str,
    features: dict[str, Any] | None = None,
    cfg: SPRTConfig = DEFAULT_CONFIG,
) -> dict[str, Any]:
    """Update SPRT state with one observation; return new state."""
    features = features or {}
    state = dict(state or {})
    llr = float(state.get("llr") or 0.0)
    n = int(state.get("n") or 0)

    delta = EVENT_LLR.get(event_type, 0.1)
    boost = float(features.get("p_ai_boost") or 0.0)
    if boost >= 0.9:
        delta += 1.0
    elif boost >= 0.6:
        delta += 0.4

    ua = str(features.get("ua") or "").lower()
    if any(k in ua for k in ("gpt", "claude", "langchain", "autogpt", "cursor")):
        delta += 0.5

    llr += delta
    n += 1
    a, b = thresholds(cfg)

    if llr >= a:
        decision = "HOSTILE"
        stopped = True
    elif llr <= b:
        decision = "BENIGN"
        stopped = True
    else:
        decision = "CONTINUE"
        stopped = False

    return {
        "schema_version": "oriole-sprt-1",
        "llr": round(llr, 4),
        "n": n,
        "decision": decision,
        "stopped": stopped,
        "alpha": cfg.alpha,
        "beta": cfg.beta,
        "threshold_a": round(a, 4),
        "threshold_b": round(b, 4),
        "last_delta": round(delta, 4),
        "last_event_type": event_type,
        "explain": (
            f"LLR={llr:.3f} vs A={a:.3f}/B={b:.3f} after {n} obs → {decision}"
        ),
    }

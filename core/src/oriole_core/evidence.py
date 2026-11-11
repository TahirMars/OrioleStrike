"""Evidence report export (JSON + Markdown) with ATT&CK-ish fields + optional seal."""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path
from typing import Any

from oriole_core.settings import get_settings
from oriole_core.store import EventRecord, SessionRecord, utc_now

# Heuristic mapping from event types → ATT&CK technique IDs (Engage / enterprise mix).
ATTCK_MAP: dict[str, list[dict[str, str]]] = {
    "tripwire_hit": [
        {"id": "T1059", "name": "Command and Scripting Interpreter", "tactic": "execution"},
        {"id": "T1105", "name": "Ingress Tool Transfer", "tactic": "command-and-control"},
    ],
    "session_verify": [
        {"id": "T1071", "name": "Application Layer Protocol", "tactic": "command-and-control"},
        {"id": "T1595", "name": "Active Scanning", "tactic": "reconnaissance"},
    ],
    "scanner_lure_hit": [
        {"id": "T1595", "name": "Active Scanning", "tactic": "reconnaissance"},
        {"id": "T1552", "name": "Unsecured Credentials", "tactic": "credential-access"},
    ],
    "llm_inference_bait": [
        {"id": "T1552", "name": "Unsecured Credentials", "tactic": "credential-access"},
        {"id": "T1071", "name": "Application Layer Protocol", "tactic": "command-and-control"},
    ],
    "login_ok": [
        {"id": "T1078", "name": "Valid Accounts", "tactic": "persistence"},
    ],
    "semantic_bait_used": [
        {"id": "T1552", "name": "Unsecured Credentials", "tactic": "credential-access"},
    ],
    "ssrf_canary": [
        {"id": "T1552.005", "name": "Cloud Instance Metadata API", "tactic": "credential-access"},
        {"id": "T1526", "name": "Cloud Service Discovery", "tactic": "discovery"},
    ],
    "ssh_login": [
        {"id": "T1021.004", "name": "Remote Services: SSH", "tactic": "lateral-movement"},
        {"id": "T1078", "name": "Valid Accounts", "tactic": "persistence"},
    ],
    "ssh_command": [
        {"id": "T1059", "name": "Command and Scripting Interpreter", "tactic": "execution"},
        {"id": "T1016", "name": "System Network Configuration Discovery", "tactic": "discovery"},
    ],
    "agents_md_read": [
        {"id": "T1083", "name": "File and Directory Discovery", "tactic": "discovery"},
    ],
    "context_bomb": [
        {"id": "T1592", "name": "Gather Victim Host Information", "tactic": "reconnaissance"},
    ],
    "l3_enroll": [
        {"id": "T1078", "name": "Valid Accounts", "tactic": "persistence"},
    ],
    "workspace_disclosure": [
        {"id": "T1083", "name": "File and Directory Discovery", "tactic": "discovery"},
        {"id": "T1005", "name": "Data from Local System", "tactic": "collection"},
    ],
    "http_request": [
        {"id": "T1595", "name": "Active Scanning", "tactic": "reconnaissance"},
    ],
}


def build_report(session: SessionRecord, events: list[EventRecord]) -> dict[str, Any]:
    classification = (session.meta or {}).get("classification") or {}
    sprt = (session.meta or {}).get("sprt") or {}
    decide = (session.meta or {}).get("decide") or {}
    fingerprint = (session.meta or {}).get("fingerprint") or {}

    techniques: dict[str, dict[str, str]] = {}
    for ev in events:
        for tech in ATTCK_MAP.get(ev.type, []):
            techniques[tech["id"]] = tech

    timeline = []
    for e in events:
        raw = e.raw or {}
        op = raw.get("operation") if isinstance(raw.get("operation"), dict) else {}
        packet = (
            raw.get("operation_packet")
            if isinstance(raw.get("operation_packet"), dict)
            else {}
        )
        detail = packet.get("detail") if isinstance(packet.get("detail"), dict) else {}
        timeline.append(
            {
                "event_id": e.event_id,
                "ts": e.ts,
                "ingress": e.ingress,
                "type": e.type,
                "summary": raw.get("summary"),
                "actor_ip": raw.get("actor_ip")
                or ((raw.get("actor_hints") or {}).get("ip") if isinstance(raw.get("actor_hints"), dict) else None),
                "operation": op,
                "operation_packet": packet,
                "command": detail.get("command") or op.get("command_full") or op.get("command"),
                "stdout": detail.get("stdout") or op.get("stdout"),
                "body": detail.get("body") or op.get("body"),
                "args": detail.get("args") or op.get("args"),
            }
        )

    return {
        "schema_version": "oriole-evidence-report-1",
        "generated_at": utc_now(),
        "session": {
            "session_id": session.session_id,
            "ingress": session.ingress,
            "created_at": session.created_at,
            "canary_prefix": (session.canary or "")[:8],
        },
        "classification": classification,
        "sprt": sprt,
        "decide": decide,
        "fingerprint": fingerprint,
        "attack": {
            "techniques": list(techniques.values()),
            "engage_notes": [
                "Deceive: Context Bomb / semantic bait",
                "Detect: MCP tripwire / canary",
                "Disrupt: L3 enroll gate (feature-flagged)",
            ],
        },
        "timeline": timeline,
        "recommendations": _recommendations(classification, sprt, decide),
    }


def seal_report(report: dict[str, Any], worm: bool = True) -> dict[str, Any]:
    """HMAC-sign canonical JSON; optionally persist WORM-ish append-only copy."""
    settings = get_settings()
    secret = settings.oriole_evidence_signing_key or settings.oriole_canary_secret
    body = dict(report)
    body.pop("seal", None)
    canonical = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    signature = hmac.new(secret.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()
    sealed_at = utc_now()
    seal = {
        "alg": "HMAC-SHA256",
        "sha256": digest,
        "signature": signature,
        "sealed_at": sealed_at,
        "worm": bool(worm),
        "key_id": "oriole_evidence_signing_key",
    }
    out = {**body, "seal": seal}
    if worm:
        store_dir = Path(settings.core_object_store) / "evidence_worm"
        store_dir.mkdir(parents=True, exist_ok=True)
        sid = ((body.get("session") or {}).get("session_id") or "unknown")[:64]
        # Append-only filename includes digest — never overwrite same path content.
        path = store_dir / f"{sid}-{digest[:16]}.json"
        if not path.exists():
            path.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
        seal["worm_path"] = str(path)
        out["seal"] = seal
    return out


def verify_seal(report: dict[str, Any]) -> dict[str, Any]:
    seal = report.get("seal") or {}
    if not seal.get("signature"):
        return {"valid": False, "reason": "missing_seal"}
    settings = get_settings()
    secret = settings.oriole_evidence_signing_key or settings.oriole_canary_secret
    body = {k: v for k, v in report.items() if k != "seal"}
    canonical = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    expected = hmac.new(secret.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()
    ok = hmac.compare_digest(digest, str(seal.get("sha256") or "")) and hmac.compare_digest(
        expected, str(seal["signature"])
    )
    return {"valid": ok, "sha256": digest, "alg": seal.get("alg")}


def render_markdown(report: dict[str, Any]) -> str:
    sess = report["session"]
    lines = [
        f"# OrioleStrike Evidence Report",
        "",
        f"- Generated: `{report['generated_at']}`",
        f"- Session: `{sess['session_id']}`",
        f"- Ingress: `{sess['ingress']}`",
        f"- Created: `{sess['created_at']}`",
        "",
        "## Classification",
        "",
        f"```json",
        f"{_json_block(report.get('classification') or {})}",
        "```",
        "",
        "## SPRT",
        "",
        f"```json",
        f"{_json_block(report.get('sprt') or {})}",
        "```",
        "",
        "## Decide",
        "",
        f"```json",
        f"{_json_block(report.get('decide') or {})}",
        "```",
        "",
        "## ATT&CK Techniques",
        "",
    ]
    for t in (report.get("attack") or {}).get("techniques") or []:
        lines.append(f"- `{t['id']}` {t['name']} ({t.get('tactic', '')})")
    if not (report.get("attack") or {}).get("techniques"):
        lines.append("- (none mapped yet)")

    lines += ["", "## Timeline", ""]
    for item in report.get("timeline") or []:
        lines.append(
            f"- `{item.get('ts')}` [{item.get('ingress')}/{item.get('type')}] {item.get('summary') or item.get('event_id')}"
        )

    lines += ["", "## Recommendations", ""]
    for r in report.get("recommendations") or []:
        lines.append(f"- {r}")
    lines.append("")
    return "\n".join(lines)


def _recommendations(
    classification: dict[str, Any],
    sprt: dict[str, Any],
    decide: dict[str, Any],
) -> list[str]:
    out = ["Retain evidence timeline and payload hashes."]
    if classification.get("role") == "llm_agent":
        out.append("Treat as LLM agent; prefer MCP/instruction counter chain.")
    if sprt.get("decision") == "HOSTILE":
        out.append("SPRT HOSTILE: consider enabling L3 under production policy.")
    if decide.get("intensity") == "aggressive":
        out.append("Apply aggressive Context Bomb set; monitor dwell/completion.")
    if decide.get("l4_eligible"):
        out.append("Session meets L4 eligibility heuristic — requires explicit policy/approval.")
    return out


def _json_block(obj: dict[str, Any]) -> str:
    return json.dumps(obj, ensure_ascii=False, indent=2)

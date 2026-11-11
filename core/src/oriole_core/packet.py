"""Per-operation attacker packet capture (complete wire/op snapshot)."""

from __future__ import annotations

from typing import Any

# Soft ceilings so a single event cannot blow up DB/object store.
MAX_TEXT = 256_000
MAX_STDOUT = 64_000
MAX_HEADERS = 64


def clip_text(value: Any, limit: int = MAX_TEXT) -> tuple[str, bool]:
    text = "" if value is None else str(value)
    if len(text) <= limit:
        return text, False
    return text[:limit], True


def _copy_jsonish(value: Any, *, depth: int = 0) -> Any:
    if depth > 8:
        return "<max_depth>"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        clipped, truncated = clip_text(value)
        return clipped if not truncated else clipped + "…[truncated]"
    if isinstance(value, bytes):
        clipped, truncated = clip_text(value.decode("utf-8", errors="replace"))
        return clipped if not truncated else clipped + "…[truncated]"
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for i, (k, v) in enumerate(value.items()):
            if i >= 200:
                out["__truncated_keys__"] = len(value) - i
                break
            out[str(k)] = _copy_jsonish(v, depth=depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        items = list(value)
        head = [_copy_jsonish(v, depth=depth + 1) for v in items[:200]]
        if len(items) > 200:
            head.append({"__truncated_items__": len(items) - 200})
        return head
    return str(value)


def build_operation_packet(
    *,
    ingress: str,
    event_type: str,
    ts: str,
    session_id: str,
    summary: str | None,
    actor_hints: dict[str, Any] | None,
    actor_ip: str,
    operation: dict[str, Any] | None,
    features: dict[str, Any] | None,
) -> dict[str, Any]:
    """Build one complete attacker-operation packet for storage / Console."""
    feat = dict(features or {})
    op = dict(operation or {})
    hints = dict(actor_hints or {})

    # Prefer explicit full command fields from SSH/persona.
    command = (
        op.get("command_full")
        or feat.get("command_full")
        or op.get("command")
        or feat.get("command")
    )
    stdout = op.get("stdout") or feat.get("stdout") or op.get("output") or feat.get("output")
    stderr = op.get("stderr") or feat.get("stderr")
    wire = op.get("wire") or feat.get("wire") or feat.get("request_packet")
    body = op.get("body") or feat.get("body") or feat.get("request_body")
    message = op.get("message") or feat.get("message") or feat.get("text")
    reply = op.get("reply") or feat.get("reply")
    args = op.get("args") or feat.get("args") or feat.get("arguments")

    command_text, command_truncated = clip_text(command) if command is not None else ("", False)
    stdout_text, stdout_truncated = clip_text(stdout, MAX_STDOUT) if stdout is not None else ("", False)
    stderr_text, stderr_truncated = clip_text(stderr, MAX_STDOUT) if stderr is not None else ("", False)
    body_text, body_truncated = clip_text(body) if body is not None else ("", False)
    message_text, message_truncated = clip_text(message) if message is not None else ("", False)
    reply_text, reply_truncated = clip_text(reply) if reply is not None else ("", False)

    packet: dict[str, Any] = {
        "schema": "oriole-operation-packet-1",
        "ingress": ingress,
        "type": event_type,
        "ts": ts,
        "session_id": session_id,
        "summary": summary,
        "actor": {
            "ip": actor_ip or hints.get("ip") or None,
            "ua": hints.get("ua") or feat.get("ua") or None,
            "user": hints.get("user") or feat.get("username") or op.get("username") or None,
        },
        "operation": _copy_jsonish(op),
    }

    detail: dict[str, Any] = {}
    if command is not None:
        detail["command"] = command_text
        detail["command_bytes"] = len(str(command))
        detail["command_truncated"] = command_truncated
    if stdout is not None:
        detail["stdout"] = stdout_text
        detail["stdout_bytes"] = len(str(stdout))
        detail["stdout_truncated"] = stdout_truncated
    if stderr is not None:
        detail["stderr"] = stderr_text
        detail["stderr_bytes"] = len(str(stderr))
        detail["stderr_truncated"] = stderr_truncated
    if body is not None:
        detail["body"] = body_text
        detail["body_bytes"] = len(str(body))
        detail["body_truncated"] = body_truncated
    if message is not None:
        detail["message"] = message_text
        detail["message_truncated"] = message_truncated
    if reply is not None:
        detail["reply"] = reply_text
        detail["reply_truncated"] = reply_truncated
    if args is not None:
        detail["args"] = _copy_jsonish(args)
    if wire is not None:
        detail["wire"] = _copy_jsonish(wire)
    for key in (
        "method",
        "path",
        "query",
        "cwd",
        "tool",
        "service",
        "task_id",
        "username",
        "callback_url",
        "job_id",
    ):
        if op.get(key) is not None:
            detail.setdefault(key, op.get(key))
        elif feat.get(key) is not None:
            detail.setdefault(key, feat.get(key))

    packet["detail"] = detail
    # Compact features snapshot without nested packet/operation to avoid recursion bloat.
    snap = {
        k: _copy_jsonish(v)
        for k, v in feat.items()
        if k
        not in {
            "operation",
            "operation_packet",
            "wire",
            "request_packet",
            "credential_reuse",
            "intent",
            "_ts",
        }
    }
    packet["features_snapshot"] = snap
    return packet

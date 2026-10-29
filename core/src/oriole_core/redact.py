"""Default redaction for L3 workspace_disclosure payloads."""

from __future__ import annotations

import re
from typing import Any

SECRET_PATTERNS = [
    re.compile(r"(?i)(api[_-]?key|token|secret|password|passwd|authorization)\s*[:=]\s*\S+"),
    re.compile(r"(?i)bearer\s+[a-z0-9._\-]+"),
    re.compile(r"sk-[a-zA-Z0-9]{10,}"),
    re.compile(r"(?i)aws_secret_access_key\s*[:=]\s*\S+"),
]


def redact_text(text: str) -> str:
    out = text
    for pat in SECRET_PATTERNS:
        out = pat.sub("[REDACTED]", out)
    return out


def redact_workspace(payload: dict[str, Any]) -> dict[str, Any]:
    """Return a copy with secret-looking strings scrubbed; keep structure."""
    return _walk(payload)


def _walk(value: Any) -> Any:
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, list):
        return [_walk(v) for v in value]
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            key_l = str(k).lower()
            if any(s in key_l for s in ("secret", "password", "token", "api_key", "apikey")):
                out[k] = "[REDACTED]"
            else:
                out[k] = _walk(v)
        return out
    return value

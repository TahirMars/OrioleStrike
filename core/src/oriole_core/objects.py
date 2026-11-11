"""Minimal object-store for raw payloads (hash + file)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from oriole_core.settings import get_settings


def _root() -> Path:
    root = Path(get_settings().core_object_store)
    root.mkdir(parents=True, exist_ok=True)
    return root


def _resolve_path(ref: str) -> Path | None:
    name = (ref or "").strip()
    if not name:
        return None
    # Accept bare digest or "<digest>.json"
    if not name.endswith(".json"):
        name = f"{name}.json"
    path = _root() / Path(name).name
    if not path.is_file():
        return None
    return path


def store_payload(payload: dict[str, Any]) -> tuple[str, str]:
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode()
    digest = hashlib.sha256(raw).hexdigest()
    path = _root() / f"{digest}.json"
    if not path.exists():
        path.write_bytes(raw)
    return digest, str(path.name)


def load_payload(ref: str) -> dict[str, Any] | None:
    path = _resolve_path(ref)
    if path is None:
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else {"value": data}


def delete_payload(ref: str) -> bool:
    path = _resolve_path(ref)
    if path is None:
        return False
    try:
        path.unlink(missing_ok=True)
        return True
    except OSError:
        return False

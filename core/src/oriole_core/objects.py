"""Minimal object-store for raw payloads (hash + file)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from oriole_core.settings import get_settings


def store_payload(payload: dict[str, Any]) -> tuple[str, str]:
    settings = get_settings()
    root = Path(settings.core_object_store)
    root.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode()
    digest = hashlib.sha256(raw).hexdigest()
    path = root / f"{digest}.json"
    if not path.exists():
        path.write_bytes(raw)
    return digest, str(path.name)

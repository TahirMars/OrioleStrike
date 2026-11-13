"""Selective text/script sampling for OpenDir LLM briefs (no binary bodies)."""

from __future__ import annotations

import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urljoin

from oriole_core.intel.verify import assert_target_allowed, quota_snapshot
from oriole_core.settings import get_settings
from oriole_core.store import utc_now

TEXT_EXTS = {
    ".md",
    ".txt",
    ".json",
    ".jsonc",
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
    ".env",
    ".sh",
    ".bash",
    ".ps1",
    ".py",
    ".js",
    ".ts",
    ".php",
    ".rb",
    ".go",
    ".rs",
    ".java",
    ".xml",
    ".csv",
    ".log",
    ".conf",
    ".cfg",
    ".properties",
    ".sql",
    ".html",
    ".htm",
    ".css",
}

BINARY_EXTS = {
    ".exe",
    ".dll",
    ".bin",
    ".so",
    ".dylib",
    ".zip",
    ".7z",
    ".rar",
    ".gz",
    ".xz",
    ".tar",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".pdf",
    ".wasm",
    ".pyc",
    ".class",
    ".jar",
    ".msi",
    ".dmg",
    ".iso",
}

_PRIORITY_NAMES = (
    "agents.md",
    "claude.md",
    "gemini.md",
    "qwen.md",
    ".env",
    "config.yaml",
    "config.yml",
    "targets.txt",
    "target.txt",
    "hosts.txt",
    "dockerfile",
    "docker-compose.yml",
)


def _ext(name: str) -> str:
    n = (name or "").lower().split("?")[0]
    if "." not in n:
        # hidden files like .env / .cursorrules
        if n.startswith(".") and "/" not in n:
            return n
        return ""
    return "." + n.rsplit(".", 1)[-1]


def classify_path(name: str) -> str:
    """Return text | binary | unknown."""
    ext = _ext(name)
    low = (name or "").lower()
    if ext in BINARY_EXTS:
        return "binary"
    if ext in TEXT_EXTS or low in {".env", ".cursorrules", ".clinerules", ".gitignore"}:
        return "text"
    if ext.startswith(".") and ext not in BINARY_EXTS:
        return "text"
    return "unknown"


def _priority(name: str) -> int:
    low = (name or "").lower()
    base = low.rsplit("/", 1)[-1]
    if base in _PRIORITY_NAMES or low.endswith(tuple(_PRIORITY_NAMES)):
        return 0
    kind = classify_path(base)
    if kind == "text":
        if base.endswith((".md", ".py", ".sh", ".ps1", ".yml", ".yaml", ".json", ".env")):
            return 1
        return 2
    if kind == "binary":
        return 9
    return 5


def select_sample_targets(candidates: list[Any], *, max_files: int) -> list[dict[str, str]]:
    """Pick (base_url, path) pairs prioritized for text samples."""
    scored: list[tuple[int, str, str, str]] = []
    for item in candidates:
        base = (getattr(item, "url", "") or "").rstrip("/") + "/"
        paths = list(getattr(item, "paths", None) or [])
        for p in paths:
            name = str(p).strip().lstrip("./")
            if not name or name.endswith("/"):
                continue
            kind = classify_path(name)
            scored.append((_priority(name), kind, base, name))
    scored.sort(key=lambda x: (x[0], x[3]))
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for _pri, kind, base, name in scored:
        full = urljoin(base, name)
        if full in seen:
            continue
        seen.add(full)
        out.append({"url": full, "path": name, "kind": kind, "base": base})
        if len(out) >= max_files * 2:  # allow binaries as metadata slots
            break
    # Prefer texts first up to max_files bodies; keep some binary metadata.
    texts = [x for x in out if x["kind"] == "text"][:max_files]
    bins = [x for x in out if x["kind"] == "binary"][: max(2, max_files // 4)]
    unknowns = [x for x in out if x["kind"] == "unknown"][:2]
    merged = texts + bins + unknowns
    # stable unique
    final: list[dict[str, str]] = []
    seen2: set[str] = set()
    for row in merged:
        if row["url"] in seen2:
            continue
        seen2.add(row["url"])
        final.append(row)
    return final[: max_files + 4]


def sample_host_files(candidates: list[Any]) -> list[dict[str, Any]]:
    settings = get_settings()
    max_files = max(1, int(settings.intel_sample_max_files or 8))
    max_bytes = max(1024, int(settings.intel_sample_max_bytes or 32768))
    targets = select_sample_targets(candidates, max_files=max_files)
    results: list[dict[str, Any]] = []
    text_fetched = 0
    for target in targets:
        kind = target["kind"]
        entry: dict[str, Any] = {
            "url": target["url"],
            "path": target["path"],
            "kind": kind,
            "fetched_at": utc_now(),
        }
        if kind == "binary":
            entry["content"] = None
            entry["note"] = "binary_metadata_only"
            results.append(entry)
            continue
        if text_fetched >= max_files:
            entry["content"] = None
            entry["note"] = "text_quota_reached"
            results.append(entry)
            continue
        try:
            assert_target_allowed(target["url"])
        except ValueError as exc:
            entry["error"] = str(exc)
            results.append(entry)
            continue
        snap = quota_snapshot()
        if snap["requests"] >= snap["request_limit"] or snap["bytes"] >= snap["byte_limit"]:
            entry["error"] = "verify_quota"
            results.append(entry)
            continue
        try:
            body, ctype, status = _fetch_bytes(target["url"], max_bytes=max_bytes)
        except Exception as exc:  # noqa: BLE001
            entry["error"] = str(exc)[:160]
            results.append(entry)
            continue
        entry["status_code"] = status
        entry["content_type"] = ctype
        entry["bytes"] = len(body)
        # Treat octet-stream / unknown binary magic as metadata-only.
        if _looks_binary(body, ctype):
            entry["kind"] = "binary"
            entry["content"] = None
            entry["note"] = "detected_binary_skip_body"
            results.append(entry)
            continue
        try:
            text = body.decode("utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            entry["content"] = None
            entry["note"] = "decode_failed"
            results.append(entry)
            continue
        entry["content"] = text[:max_bytes]
        entry["truncated"] = len(text) > max_bytes
        text_fetched += 1
        results.append(entry)
    return results


def _looks_binary(body: bytes, content_type: str) -> bool:
    ctype = (content_type or "").lower()
    if ctype.startswith("text/") or "json" in ctype or "javascript" in ctype or "xml" in ctype:
        return False
    if "octet-stream" in ctype or "image/" in ctype or "application/zip" in ctype:
        return True
    if not body:
        return False
    # NUL byte or high ratio of non-text
    if b"\x00" in body[:512]:
        return True
    sample = body[:512]
    nontext = sum(1 for b in sample if b < 9 or (13 < b < 32))
    return nontext > len(sample) * 0.3


def _fetch_bytes(url: str, *, max_bytes: int) -> tuple[bytes, str, int]:
    # Reuse verify quota counters by importing private roll via fetch side effect.
    from oriole_core.intel import verify as verify_mod

    verify_mod._roll_day()  # noqa: SLF001
    verify_mod._quota.requests += 1  # noqa: SLF001
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "oriole-strike-intel-sample/1"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=get_settings().intel_verify_timeout_seconds) as resp:
            ctype = str(resp.headers.get("Content-Type") or "")
            status = int(getattr(resp, "status", 200) or 200)
            chunks: list[bytes] = []
            total = 0
            while total < max_bytes:
                piece = resp.read(min(4096, max_bytes - total))
                if not piece:
                    break
                chunks.append(piece)
                total += len(piece)
            data = b"".join(chunks)
            verify_mod._quota.bytes += len(data)  # noqa: SLF001
            return data, ctype, status
    except urllib.error.HTTPError as exc:
        detail = exc.read(256)
        verify_mod._quota.bytes += len(detail)  # noqa: SLF001
        raise RuntimeError(f"sample_http_{exc.code}") from exc

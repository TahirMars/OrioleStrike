"""Live listing fetch with TARGET_ACCESS guards and daily quotas."""

from __future__ import annotations

import ipaddress
import re
import socket
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import date
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlparse

from oriole_core.settings import get_settings

_HREF = re.compile(r'href=["\']([^"\']+)["\']', re.I)
_INDEX_OF = re.compile(r"index of|directory listing|directory contents", re.I)

_BLOCKED_HOSTS = {
    "localhost",
    "metadata.google.internal",
    "metadata.google.com",
}
_BLOCKED_NETS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
]


class _LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.hrefs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "a":
            return
        for k, v in attrs:
            if k.lower() == "href" and v:
                self.hrefs.append(v)


@dataclass
class VerifyQuota:
    day: str = ""
    requests: int = 0
    bytes: int = 0


_quota = VerifyQuota()


def reset_verify_quota() -> None:
    global _quota
    _quota = VerifyQuota()


def quota_snapshot() -> dict[str, Any]:
    settings = get_settings()
    _roll_day()
    return {
        "day": _quota.day,
        "requests": _quota.requests,
        "bytes": _quota.bytes,
        "request_limit": settings.intel_verify_daily_requests,
        "byte_limit": settings.intel_verify_daily_bytes,
    }


def _roll_day() -> None:
    today = date.today().isoformat()
    if _quota.day != today:
        _quota.day = today
        _quota.requests = 0
        _quota.bytes = 0


def assert_target_allowed(url: str) -> None:
    """Raise ValueError if URL violates TARGET_ACCESS (SSRF / private)."""
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("verify_scheme_not_allowed")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("verify_host_missing")
    if host in _BLOCKED_HOSTS or host.endswith(".local") or host.endswith(".internal"):
        raise ValueError("verify_host_blocked")
    # Literal IP?
    try:
        ip = ipaddress.ip_address(host)
        for net in _BLOCKED_NETS:
            if ip in net:
                raise ValueError("verify_private_ip_blocked")
        return
    except ValueError as exc:
        if str(exc) == "verify_private_ip_blocked":
            raise
    # Resolve DNS and check all A/AAAA
    try:
        infos = socket.getaddrinfo(host, parsed.port or 80, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError("verify_dns_failed") from exc
    for info in infos:
        addr = info[4][0]
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            continue
        for net in _BLOCKED_NETS:
            if ip in net:
                raise ValueError("verify_resolved_private_ip")


def parse_listing(html: str, base_url: str) -> tuple[str, list[str]]:
    """Return (listing_text, paths) from HTML Index-of or link soup."""
    parser = _LinkParser()
    try:
        parser.feed(html)
    except Exception:  # noqa: BLE001
        parser.hrefs = _HREF.findall(html)
    paths: list[str] = []
    for href in parser.hrefs:
        if href.startswith("#") or href.startswith("?") or href.startswith("javascript:"):
            continue
        if href in {".", "./", "..", "../"}:
            continue
        # Prefer relative path names for fingerprinting.
        name = href.split("?")[0].rstrip("/")
        if "://" in name:
            try:
                name = urlparse(name).path.rstrip("/").split("/")[-1] or name
            except Exception:  # noqa: BLE001
                pass
        else:
            name = name.split("/")[-1] or name
        if name and name not in paths:
            paths.append(name[:240])
        if len(paths) >= 200:
            break
    text = html
    if not _INDEX_OF.search(html[:2000]) and paths:
        text = "Index of /\n" + "\n".join(paths)
    # Keep base_url referenced for callers that log evidence.
    _ = base_url
    return text[:100_000], paths


@dataclass
class VerifyResult:
    ok: bool
    url: str
    status_code: int = 0
    listing_text: str = ""
    paths: list[str] = field(default_factory=list)
    fetched_bytes: int = 0
    error: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)


def fetch_listing(url: str) -> VerifyResult:
    """GET URL under quota + TARGET_ACCESS; parse directory listing."""
    settings = get_settings()
    if not settings.feature_on("oriole_intel_verify"):
        return VerifyResult(ok=False, url=url, error="verify_disabled")

    _roll_day()
    if _quota.requests >= settings.intel_verify_daily_requests:
        return VerifyResult(ok=False, url=url, error="verify_quota_requests")
    if _quota.bytes >= settings.intel_verify_daily_bytes:
        return VerifyResult(ok=False, url=url, error="verify_quota_bytes")

    try:
        assert_target_allowed(url)
    except ValueError as exc:
        return VerifyResult(ok=False, url=url, error=str(exc))

    max_bytes = max(4096, settings.intel_verify_max_bytes)
    timeout = max(3, settings.intel_verify_timeout_seconds)
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "OrioleStrike-IntelVerify/1.0", "Accept": "text/html,*/*"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200) or 200
            raw = resp.read(max_bytes + 1)
    except urllib.error.HTTPError as exc:
        body = exc.read(max_bytes) if hasattr(exc, "read") else b""
        _quota.requests += 1
        _quota.bytes += len(body)
        if exc.code in {401, 403, 404}:
            return VerifyResult(
                ok=False,
                url=url,
                status_code=exc.code,
                error=f"http_{exc.code}",
                fetched_bytes=len(body),
                evidence={"status_code": exc.code, "fetched_bytes": len(body)},
            )
        return VerifyResult(ok=False, url=url, status_code=exc.code, error=f"http_{exc.code}")
    except Exception as exc:  # noqa: BLE001
        return VerifyResult(ok=False, url=url, error=f"fetch_failed:{type(exc).__name__}")

    truncated = len(raw) > max_bytes
    raw = raw[:max_bytes]
    _quota.requests += 1
    _quota.bytes += len(raw)
    try:
        text = raw.decode("utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        text = raw.decode("latin-1", errors="replace")

    listing_text, paths = parse_listing(text, url)
    evidence = {
        "status_code": status,
        "fetched_bytes": len(raw),
        "truncated": truncated,
        "path_sample": paths[:40],
        "path_count": len(paths),
    }
    return VerifyResult(
        ok=True,
        url=url,
        status_code=status,
        listing_text=listing_text,
        paths=paths,
        fetched_bytes=len(raw),
        evidence=evidence,
    )

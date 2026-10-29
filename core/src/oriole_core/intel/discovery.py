"""Pluggable discovery sources for asset intelligence (P2-09)."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Protocol

from oriole_core.settings import get_settings
from oriole_core.store import utc_now


@dataclass
class DiscoveryHit:
    url: str
    title: str = ""
    listing_text: str = ""
    paths: list[str] = field(default_factory=list)
    source: str = ""
    raw: dict[str, Any] = field(default_factory=dict)


class DiscoverySource(Protocol):
    id: str
    name: str

    def configured(self) -> bool: ...

    def search(self, query: str, limit: int = 10) -> list[DiscoveryHit]: ...


class ManualDemoSource:
    """Deterministic offline hits for labs / no-key environments."""

    id = "demo"
    name = "Demo (offline)"

    def configured(self) -> bool:
        return True

    def search(self, query: str, limit: int = 10) -> list[DiscoveryHit]:
        q = (query or "opendir").strip() or "opendir"
        samples = [
            DiscoveryHit(
                url=f"http://203.0.113.10/{q}/",
                title="Index of /",
                listing_text="AGENTS.md\nCLAUDE.md\n.cursor/\nruns/",
                paths=["AGENTS.md", "CLAUDE.md", ".cursor/", "runs/"],
                source=self.id,
            ),
            DiscoveryHit(
                url="http://198.51.100.44:8080/",
                title="CyberStrikeAI Console",
                listing_text="CyberStrikeAI login\napi/\nsessions/",
                paths=["api/", "sessions/"],
                source=self.id,
            ),
            DiscoveryHit(
                url="https://example.invalid/artex/",
                title="ARTEX Platform",
                listing_text="Welcome to ARTEX AI pentest console",
                paths=[],
                source=self.id,
            ),
        ]
        return samples[: max(1, min(limit, len(samples)))]


class NetlasSource:
    id = "netlas"
    name = "Netlas"

    def configured(self) -> bool:
        return bool(get_settings().netlas_api_key)

    def search(self, query: str, limit: int = 10) -> list[DiscoveryHit]:
        key = get_settings().netlas_api_key
        if not key:
            return []
        # Netlas responses responses API (simplified); fail soft to empty.
        url = "https://app.netlas.io/api/responses/?q=" + urllib.parse.quote(query or "*")
        data = _http_json(url, headers={"X-API-Key": key})
        items = data.get("items") or data.get("data") or []
        hits: list[DiscoveryHit] = []
        for item in items[:limit]:
            data_obj = item.get("data") if isinstance(item, dict) else {}
            uri = (
                (data_obj or {}).get("uri")
                or (data_obj or {}).get("url")
                or item.get("uri")
                or ""
            )
            if not uri:
                continue
            hits.append(
                DiscoveryHit(
                    url=str(uri),
                    title=str((data_obj or {}).get("title") or ""),
                    listing_text=str((data_obj or {}).get("body") or "")[:4000],
                    source=self.id,
                    raw={"id": item.get("id")},
                )
            )
        return hits


class LeakIXSource:
    id = "leakix"
    name = "LeakIX"

    def configured(self) -> bool:
        return bool(get_settings().leakix_api_key)

    def search(self, query: str, limit: int = 10) -> list[DiscoveryHit]:
        key = get_settings().leakix_api_key
        if not key:
            return []
        q = urllib.parse.quote(query or "directory listing")
        url = f"https://leakix.net/search?scope=service&q={q}"
        data = _http_json(url, headers={"api-key": key, "Accept": "application/json"})
        rows = data if isinstance(data, list) else data.get("results") or []
        hits: list[DiscoveryHit] = []
        for row in rows[:limit]:
            host = row.get("ip") or row.get("host") or ""
            port = row.get("port") or ""
            proto = (row.get("protocol") or "http").lower()
            path = ""
            if isinstance(row.get("data"), dict):
                path = str(row["data"].get("path") or "")
            uri = f"{proto}://{host}:{port}{path}" if host else ""
            if not uri:
                continue
            hits.append(
                DiscoveryHit(
                    url=uri,
                    title=str(row.get("summary") or "LeakIX hit"),
                    listing_text=json.dumps(row.get("data") or {})[:4000],
                    source=self.id,
                    raw={"event_type": row.get("event_type")},
                )
            )
        return hits


class CensysSource:
    id = "censys"
    name = "Censys"

    def configured(self) -> bool:
        s = get_settings()
        return bool(s.censys_api_id and s.censys_api_secret)

    def search(self, query: str, limit: int = 10) -> list[DiscoveryHit]:
        s = get_settings()
        if not (s.censys_api_id and s.censys_api_secret):
            return []
        # Censys Search v2 hosts — soft fail; many accounts need paid plan.
        import base64

        token = base64.b64encode(f"{s.censys_api_id}:{s.censys_api_secret}".encode()).decode()
        url = "https://search.censys.io/api/v2/hosts/search"
        payload = {"q": query or "services.http.response.html_title: Index of", "per_page": min(limit, 25)}
        data = _http_json(
            url,
            payload=payload,
            headers={"Authorization": f"Basic {token}", "Content-Type": "application/json"},
            method="POST",
        )
        hits: list[DiscoveryHit] = []
        for row in ((data.get("result") or {}).get("hits") or [])[:limit]:
            ip = row.get("ip") or ""
            if not ip:
                continue
            hits.append(
                DiscoveryHit(
                    url=f"http://{ip}/",
                    title="Censys host",
                    listing_text=json.dumps(row.get("services") or [])[:4000],
                    source=self.id,
                    raw={"ip": ip},
                )
            )
        return hits


class UrlscanSource:
    id = "urlscan"
    name = "urlscan.io"

    def configured(self) -> bool:
        return bool(get_settings().urlscan_api_key)

    def search(self, query: str, limit: int = 10) -> list[DiscoveryHit]:
        key = get_settings().urlscan_api_key
        if not key:
            return []
        q = urllib.parse.quote(query or "page.title:Index of")
        url = f"https://urlscan.io/api/v1/search/?q={q}&size={min(limit, 50)}"
        data = _http_json(url, headers={"API-Key": key})
        hits: list[DiscoveryHit] = []
        for row in (data.get("results") or [])[:limit]:
            page = row.get("page") or {}
            uri = page.get("url") or ""
            if not uri:
                continue
            hits.append(
                DiscoveryHit(
                    url=str(uri),
                    title=str(page.get("title") or ""),
                    listing_text=str(page.get("domain") or ""),
                    source=self.id,
                    raw={"_id": row.get("_id")},
                )
            )
        return hits


def _http_json(
    url: str,
    headers: dict[str, str] | None = None,
    payload: dict[str, Any] | None = None,
    method: str = "GET",
) -> Any:
    body = None
    hdrs = {"User-Agent": "oriole-strike-discovery/1", **(headers or {})}
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
        method = method or "POST"
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:200]
        raise RuntimeError(f"{exc.code}:{detail}") from exc


class DiscoveryRegistry:
    def __init__(self) -> None:
        self._sources: dict[str, DiscoverySource] = {
            s.id: s
            for s in (
                ManualDemoSource(),
                NetlasSource(),
                LeakIXSource(),
                CensysSource(),
                UrlscanSource(),
            )
        }
        self._quota_day = ""
        self._quota_used = 0

    def list_sources(self) -> list[dict[str, Any]]:
        return [
            {
                "id": s.id,
                "name": s.name,
                "configured": s.configured(),
            }
            for s in self._sources.values()
        ]

    def search(
        self,
        source_ids: list[str] | None,
        query: str,
        limit: int = 10,
        nominate: bool = True,
    ) -> dict[str, Any]:
        settings = get_settings()
        day = utc_now()[:10]
        if self._quota_day != day:
            self._quota_day = day
            self._quota_used = 0
        if self._quota_used >= settings.discovery_daily_quota:
            return {
                "status": "quota_exceeded",
                "quota_used": self._quota_used,
                "quota": settings.discovery_daily_quota,
                "hits": [],
                "nominated": [],
            }

        wanted = source_ids or ["demo"]
        hits: list[DiscoveryHit] = []
        errors: dict[str, str] = {}
        for sid in wanted:
            src = self._sources.get(sid)
            if not src:
                errors[sid] = "unknown_source"
                continue
            if not src.configured():
                errors[sid] = "not_configured"
                continue
            try:
                found = src.search(query, limit=limit)
                hits.extend(found)
                self._quota_used += 1
            except Exception as exc:  # noqa: BLE001
                errors[sid] = str(exc)[:160]

        nominated: list[str] = []
        if nominate and hits:
            from oriole_core.intel.service import get_intel_service

            svc = get_intel_service()
            for h in hits:
                item = svc.nominate(
                    url=h.url,
                    title=h.title,
                    source=h.source,
                    listing_text=h.listing_text,
                    paths=h.paths,
                )
                nominated.append(item.id)

        return {
            "status": "ok",
            "query": query,
            "quota_used": self._quota_used,
            "quota": settings.discovery_daily_quota,
            "errors": errors,
            "hits": [
                {
                    "url": h.url,
                    "title": h.title,
                    "source": h.source,
                    "paths": h.paths,
                }
                for h in hits
            ],
            "nominated": nominated,
            "ts": utc_now(),
        }


_discovery = DiscoveryRegistry()


def get_discovery() -> DiscoveryRegistry:
    return _discovery

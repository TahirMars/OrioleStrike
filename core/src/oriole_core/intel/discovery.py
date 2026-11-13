"""Pluggable discovery sources for asset intelligence (P2-09)."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Protocol

from oriole_core.intel.discovery_queries import (
    list_presets as _query_presets,
    resolve_fofa_query,
    resolve_shodan_query,
)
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
    threat_intel: dict[str, Any] = field(default_factory=dict)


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


class FofaSource:
    """FOFA Search API — PivotTrace-aligned title/body open-dir presets.

    Auth: ``FOFA_API_KEY`` only (key-only auth).
    """

    id = "fofa"
    name = "FOFA"

    def configured(self) -> bool:
        return bool(get_settings().fofa_api_key)

    def search(self, query: str, limit: int = 10) -> list[DiscoveryHit]:
        import base64

        s = get_settings()
        if not s.fofa_api_key:
            return []
        resolved, preset = resolve_fofa_query(query)
        qbase64 = base64.b64encode(resolved.encode("utf-8")).decode("ascii")
        fields = "host,ip,port,protocol,title,link,server"
        params = urllib.parse.urlencode(
            {
                "key": s.fofa_api_key,
                "qbase64": qbase64,
                "size": min(max(limit, 1), 100),
                "fields": fields,
            }
        )
        data = _http_json(f"https://fofa.info/api/v1/search/all?{params}")
        if data.get("error"):
            raise RuntimeError(str(data.get("errmsg") or data.get("error") or "fofa_error"))
        field_names = [f.strip() for f in fields.split(",")]
        hits: list[DiscoveryHit] = []
        for row in data.get("results") or []:
            if isinstance(row, dict):
                mapped = {k: row.get(k, "") for k in field_names}
            elif isinstance(row, list):
                mapped = {
                    field_names[i]: row[i] if i < len(row) else ""
                    for i in range(len(field_names))
                }
            else:
                continue
            uri = _fofa_url(mapped)
            if not uri:
                continue
            hits.append(
                DiscoveryHit(
                    url=uri,
                    title=str(mapped.get("title") or "FOFA hit"),
                    listing_text=str(mapped.get("server") or ""),
                    source=self.id,
                    raw={"preset": preset, "query": resolved, "ip": mapped.get("ip")},
                )
            )
            if len(hits) >= limit:
                break
        return hits


class ShodanSource:
    """Shodan host search — fixed AND sub-combos per PivotTrace Shodan notes."""

    id = "shodan"
    name = "Shodan"

    def configured(self) -> bool:
        return bool(get_settings().shodan_api_key)

    def search(self, query: str, limit: int = 10) -> list[DiscoveryHit]:
        key = get_settings().shodan_api_key
        if not key:
            return []
        resolved, preset = resolve_shodan_query(query)
        params = urllib.parse.urlencode(
            {
                "key": key,
                "query": resolved,
                "minify": "true",
            }
        )
        data = _http_json(f"https://api.shodan.io/shodan/host/search?{params}")
        hits: list[DiscoveryHit] = []
        for row in data.get("matches") or []:
            uri = _shodan_url(row)
            if not uri:
                continue
            http = row.get("http") if isinstance(row.get("http"), dict) else {}
            title = str((http or {}).get("title") or row.get("product") or "Shodan hit")
            body_snip = str((http or {}).get("html") or row.get("data") or "")[:4000]
            hits.append(
                DiscoveryHit(
                    url=uri,
                    title=title,
                    listing_text=body_snip,
                    source=self.id,
                    raw={
                        "preset": preset,
                        "query": resolved,
                        "ip": row.get("ip_str"),
                        "port": row.get("port"),
                    },
                )
            )
            if len(hits) >= limit:
                break
        return hits


def _abusech_auth_key(*, prefer: str = "") -> str:
    s = get_settings()
    if prefer == "threatfox":
        return (s.threatfox_auth_key or s.abusech_auth_key or "").strip()
    if prefer == "urlhaus":
        return (s.urlhaus_auth_key or s.abusech_auth_key or "").strip()
    return (s.abusech_auth_key or s.threatfox_auth_key or s.urlhaus_auth_key or "").strip()


class ThreatFoxSource:
    """abuse.ch ThreatFox — malware IOC URLs / hosts (Auth-Key)."""

    id = "threatfox"
    name = "ThreatFox"

    def configured(self) -> bool:
        return bool(_abusech_auth_key(prefer="threatfox"))

    def search(self, query: str, limit: int = 10) -> list[DiscoveryHit]:
        key = _abusech_auth_key(prefer="threatfox")
        if not key:
            return []
        q = (query or "").strip()
        # Preset aliases → recent URL IOCs; otherwise search_ioc / get_iocs.
        if q.lower() in {"opendir", "directory listing", "directory-baseline", "ai-security", "ai-workspace", "threat"}:
            payload = {"query": "get_iocs", "days": 3}
        else:
            payload = {"query": "search_ioc", "search_term": q, "exact_match": False}
        data = _http_json(
            "https://threatfox-api.abuse.ch/api/v1/",
            headers={"Auth-Key": key, "Content-Type": "application/json"},
            payload=payload,
            method="POST",
        )
        if str(data.get("query_status") or "").lower() not in {"ok", "no_result", ""}:
            # soft-fail empty on no_result; raise on hard errors
            status = str(data.get("query_status") or "")
            if status and status not in {"no_result", "ok"}:
                raise RuntimeError(f"threatfox:{status}")
        rows = data.get("data") or []
        if isinstance(rows, dict):
            rows = list(rows.values())
        hits: list[DiscoveryHit] = []
        needle = q.lower()
        for row in rows:
            if not isinstance(row, dict):
                continue
            ioc = str(row.get("ioc") or "").strip()
            ioc_type = str(row.get("ioc_type") or "").lower()
            if not ioc:
                continue
            if ioc_type and ioc_type not in {"url", "domain", "ip:port", "ip"}:
                continue
            uri = _threatfox_url(ioc, ioc_type)
            if not uri:
                continue
            if needle and needle not in {
                "opendir",
                "directory listing",
                "directory-baseline",
                "ai-security",
                "ai-workspace",
                "threat",
            }:
                blob = " ".join(
                    str(row.get(k) or "")
                    for k in ("ioc", "malware", "malware_printable", "threat_type", "tags")
                ).lower()
                if needle not in blob and needle not in uri.lower():
                    continue
            malware = str(row.get("malware_printable") or row.get("malware") or "")
            tags = row.get("tags") if isinstance(row.get("tags"), list) else []
            threat = str(row.get("threat_type") or "")
            hits.append(
                DiscoveryHit(
                    url=uri,
                    title=f"ThreatFox · {malware or threat or ioc_type or 'ioc'}",
                    listing_text=f"malware={malware}\nthreat={threat}\ntags={','.join(str(t) for t in tags)}",
                    source=self.id,
                    raw={"id": row.get("id"), "ioc_type": ioc_type},
                    threat_intel={
                        "feed": "threatfox",
                        "malware": malware,
                        "threat": threat,
                        "tags": [str(t) for t in tags],
                        "ioc_type": ioc_type,
                        "reference": row.get("reference") or "",
                    },
                )
            )
            if len(hits) >= limit:
                break
        return hits


class UrlhausSource:
    """abuse.ch URLhaus — malware distribution URLs (Auth-Key)."""

    id = "urlhaus"
    name = "URLhaus"

    def configured(self) -> bool:
        return bool(_abusech_auth_key(prefer="urlhaus"))

    def search(self, query: str, limit: int = 10) -> list[DiscoveryHit]:
        key = _abusech_auth_key(prefer="urlhaus")
        if not key:
            return []
        size = min(max(limit, 1), 100)
        data = _http_json(
            f"https://urlhaus-api.abuse.ch/v1/urls/recent/limit/{size}/",
            headers={"Auth-Key": key, "Accept": "application/json"},
        )
        status = str(data.get("query_status") or "").lower()
        if status and status not in {"ok", "no_results", "no_result"}:
            raise RuntimeError(f"urlhaus:{status}")
        rows = data.get("urls") or []
        hits: list[DiscoveryHit] = []
        needle = (query or "").strip().lower()
        aliases = {
            "opendir",
            "directory listing",
            "directory-baseline",
            "ai-security",
            "ai-workspace",
            "threat",
        }
        for row in rows:
            if not isinstance(row, dict):
                continue
            uri = str(row.get("url") or "").strip()
            if not uri.startswith("http://") and not uri.startswith("https://"):
                continue
            tags = row.get("tags") if isinstance(row.get("tags"), list) else []
            threat = str(row.get("threat") or "malware_download")
            host = str(row.get("host") or "")
            if needle and needle not in aliases:
                blob = " ".join([uri, host, threat, " ".join(str(t) for t in tags)]).lower()
                if needle not in blob:
                    continue
            hits.append(
                DiscoveryHit(
                    url=uri,
                    title=f"URLhaus · {threat}",
                    listing_text=f"host={host}\nthreat={threat}\ntags={','.join(str(t) for t in tags)}\nstatus={row.get('url_status') or ''}",
                    source=self.id,
                    raw={"id": row.get("id"), "urlhaus_reference": row.get("urlhaus_reference")},
                    threat_intel={
                        "feed": "urlhaus",
                        "threat": threat,
                        "tags": [str(t) for t in tags],
                        "host": host,
                        "url_status": row.get("url_status") or "",
                        "reference": row.get("urlhaus_reference") or "",
                    },
                )
            )
            if len(hits) >= limit:
                break
        return hits


def _threatfox_url(ioc: str, ioc_type: str) -> str:
    raw = (ioc or "").strip()
    if not raw:
        return ""
    if raw.startswith("http://") or raw.startswith("https://"):
        return raw
    if ioc_type == "domain" or ("." in raw and "://" not in raw and not raw.replace(".", "").isdigit()):
        return f"http://{raw}/"
    if ioc_type in {"ip", "ip:port"} or raw.replace(".", "").replace(":", "").isdigit():
        if ":" in raw:
            host, port = raw.rsplit(":", 1)
            return f"http://{host}:{port}/"
        return f"http://{raw}/"
    return ""


def _fofa_url(mapped: dict[str, Any]) -> str:
    link = str(mapped.get("link") or "").strip()
    if link.startswith("http://") or link.startswith("https://"):
        return link
    host = str(mapped.get("host") or "").strip()
    ip = str(mapped.get("ip") or "").strip()
    port = str(mapped.get("port") or "").strip()
    proto = str(mapped.get("protocol") or "http").strip().lower() or "http"
    if proto in {"http/ssl", "https"}:
        proto = "https"
    elif proto not in {"http", "https"}:
        proto = "https" if port == "443" else "http"
    target = host or ip
    if not target:
        return ""
    if "://" in target:
        return target
    # host may already include port (FOFA often returns host:port).
    if ":" in target.split("/")[0]:
        return f"{proto}://{target}/"
    if port and port not in {"80", "443"}:
        return f"{proto}://{target}:{port}/"
    return f"{proto}://{target}/"


def _shodan_url(row: dict[str, Any]) -> str:
    http = row.get("http") if isinstance(row.get("http"), dict) else {}
    hostnames = row.get("hostnames") if isinstance(row.get("hostnames"), list) else []
    ip = str(row.get("ip_str") or "").strip()
    port = int(row.get("port") or 0)
    ssl = bool(row.get("ssl") or (http or {}).get("host") and port == 443)
    # Prefer explicit HTTP host header when present.
    host = str((http or {}).get("host") or (hostnames[0] if hostnames else "") or ip).strip()
    if not host:
        return ""
    # Strip :port from host header if duplicated.
    if host.count(":") == 1 and host.rsplit(":", 1)[-1].isdigit():
        host_only, host_port = host.rsplit(":", 1)
        host = host_only
        if not port:
            port = int(host_port)
    proto = "https" if ssl or port == 443 else "http"
    if port and port not in {80, 443}:
        return f"{proto}://{host}:{port}/"
    return f"{proto}://{host}/"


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
                FofaSource(),
                ShodanSource(),
                ThreatFoxSource(),
                UrlhausSource(),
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

    def list_presets(self) -> dict[str, list[dict[str, Any]]]:
        return _query_presets()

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
                    threat_intel=h.threat_intel or None,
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

from uuid import uuid4

from contextlib import asynccontextmanager
from difflib import SequenceMatcher
from pathlib import Path
import re
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.base import BaseHTTPMiddleware

from oriole_core import __version__
from oriole_core.auth import extract_bearer, get_auth
import hmac as _hmac

from oriole_core.canary import is_platform_session_id, mint_canary, new_session_id
from oriole_core.counter import get_counter_host
from oriole_core.counter.approval import approval_registry
from oriole_core.counter.tasks import task_registry
from oriole_core.decide import decide
from oriole_core.enroll import enroll_registry
from oriole_core.evidence import build_report, render_markdown, seal_report, verify_seal
from oriole_core.fingerprint import match_fingerprint, merge_fingerprint
from oriole_core.model_identity import (
    fingerprint_hit_from_identity,
    observe_model_identity,
)
from oriole_core.intel import get_intel_service
from oriole_core.models import (
    ApprovalDecideRequest,
    ApprovalRequest,
    AuditRecord,
    CallbackRequest,
    CounterEnsureRequest,
    CounterRunRequest,
    CreateSessionRequest,
    CreateSessionResponse,
    DiscoverySearchRequest,
    EnrollRequest,
    HeartbeatRequest,
    IntelClassificationRequest,
    IntelCorrelateRequest,
    IntelNominateRequest,
    IntelRecheckRequest,
    IntelReviewRequest,
    ConfigPublishRequest,
    LoginRequest,
    MonitorSubscribeRequest,
    NodeHeartbeatRequest,
    NodeRegisterRequest,
    PersonaChatRequest,
    PluginManifestRequest,
    SessionDeleteRequest,
    SessionEventIn,
    SessionView,
    TaskReportRequest,
    TimelineItem,
    WorkspaceDisclosureRequest,
)
from oriole_core.bus import get_bus, reset_bus
from oriole_core.config_center import get_config_center
from oriole_core.db import build_store
from oriole_core.intel.discovery import get_discovery
from oriole_core.intel.monitor import get_intel_monitor
from oriole_core.nodes import get_node_registry
from oriole_core.plugins_repo import get_plugin_repo
from oriole_core.kpi import compute_kpis
from oriole_core.objects import delete_payload, load_payload, store_payload
from oriole_core.packet import build_operation_packet
from oriole_core.persona import get_persona_engine
from oriole_core.redact import redact_workspace
from oriole_core.rules_hot import get_rule_loader
from oriole_core.sense import classify_event, merge_classification
from oriole_core.settings import get_settings
from oriole_core.siem import get_siem
from oriole_core.sprt import observe as sprt_observe
from oriole_core.store import AuditEntry, EventRecord, SessionRecord, store, utc_now

def bootstrap_persist() -> None:
    """Bind AppDB-backed store and reload durable registries (SQLite/Postgres)."""
    from oriole_core.auth import reset_auth
    from oriole_core.config_center import reset_config_center, get_config_center
    from oriole_core.counter.approval import reset_approval_registry
    from oriole_core.counter.tasks import reset_task_registry
    from oriole_core.enroll import reset_enroll_registry
    from oriole_core.intel.hosts import reset_host_service
    from oriole_core.intel.monitor import reset_intel_monitor
    from oriole_core.intel.service import reset_intel_service
    from oriole_core.cred_reuse import reset_cred_reuse, get_cred_reuse
    from oriole_core.nodes import reset_node_registry, get_node_registry
    from oriole_core.plugins_repo import reset_plugin_repo, get_plugin_repo

    store.use(build_store())
    reset_intel_service()
    reset_host_service()
    reset_intel_monitor()
    reset_enroll_registry()
    reset_approval_registry()
    reset_task_registry()
    reset_node_registry()
    reset_config_center()
    reset_plugin_repo()
    reset_cred_reuse()
    reset_auth()
    get_auth()
    get_node_registry()
    get_config_center()
    get_plugin_repo()
    get_cred_reuse()
    get_rule_loader().reload()
    reset_bus()
    get_bus()


@asynccontextmanager
async def _lifespan(_app: FastAPI):
    bootstrap_persist()
    from oriole_core.intel.scheduler import start_intel_scheduler, stop_intel_scheduler

    start_intel_scheduler()
    try:
        yield
    finally:
        await stop_intel_scheduler()


app = FastAPI(title="OrioleStrike Core", version=__version__, lifespan=_lifespan)
# Eager bind so TestClient / import-time callers also use AppDB (lifespan may be skipped).
bootstrap_persist()


class AuthMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        auth = get_auth()
        admin_token = extract_bearer(request.headers.get("authorization"))
        if not admin_token:
            admin_token = request.cookies.get("oriole_admin_token")
        service_token = request.headers.get("x-oriole-service-token")
        try:
            principal = auth.authorize(path, request.method, admin_token, service_token)
            request.state.principal = principal
        except PermissionError:
            return JSONResponse(
                status_code=401,
                content={"error": "unauthorized", "detail": "login_or_service_token_required"},
                headers={"WWW-Authenticate": "Bearer"},
            )
        return await call_next(request)


app.add_middleware(AuthMiddleware)


def _record_event(record: EventRecord) -> None:
    store.append_event(record)
    raw = record.raw or {"type": record.type, "session_id": record.session_id}
    try:
        get_siem().emit_event(raw)
    except Exception:  # noqa: BLE001
        pass
    try:
        get_bus().publish("session.event", raw)
    except Exception:  # noqa: BLE001
        pass


def _merge_intent(existing: dict, incoming: dict) -> dict:
    if not incoming or not incoming.get("hits"):
        return existing or {}
    if not existing or not existing.get("hits"):
        return {
            **incoming,
            "first_seen": utc_now(),
            "last_seen": utc_now(),
            "hit_count": len(incoming.get("hits") or []),
        }
    seen = {h.get("id") for h in (existing.get("hits") or [])}
    hits = list(existing.get("hits") or [])
    for h in incoming.get("hits") or []:
        if h.get("id") not in seen:
            hits.append(h)
            seen.add(h.get("id"))
    return {
        "rule_bank": incoming.get("rule_bank") or existing.get("rule_bank"),
        "hits": hits,
        "score": round(
            max(float(existing.get("score") or 0), float(incoming.get("score") or 0)),
            4,
        ),
        "first_seen": existing.get("first_seen") or utc_now(),
        "last_seen": utc_now(),
        "hit_count": len(hits),
    }


_CONSOLE_DIR = Path(__file__).resolve().parent / "console_static"
if _CONSOLE_DIR.is_dir():
    app.mount("/console/assets", StaticFiles(directory=str(_CONSOLE_DIR)), name="console-assets")


@app.get("/")
def root_redirect() -> RedirectResponse:
    return RedirectResponse(url="/console/")


@app.get("/console")
@app.get("/console/")
def console_index() -> FileResponse:
    index = _CONSOLE_DIR / "index.html"
    if not index.is_file():
        raise HTTPException(status_code=404, detail="console_not_packaged")
    return FileResponse(index)


@app.get("/console/login")
@app.get("/console/login.html")
def console_login() -> FileResponse:
    page = _CONSOLE_DIR / "login.html"
    if not page.is_file():
        raise HTTPException(status_code=404, detail="login_not_packaged")
    return FileResponse(page)


@app.get("/health")
def health() -> dict:
    settings = get_settings()
    return {
        "status": "ok",
        "service": "oriole-core",
        "version": __version__,
        "ts": utc_now(),
        "env": settings.oriole_env,
        "features": {
            "deception": settings.feature_on("oriole_deception"),
            "l3": settings.feature_on("oriole_l3"),
            "l4": settings.feature_on("oriole_l4"),
            "persona": settings.feature_on("oriole_persona"),
            "auth": get_auth().enabled(),
        },
        "store": getattr(store, "backend", "memory"),
        "siem": bool(settings.siem_webhook_url),
        "bus": get_bus().backend,
        "auth": get_auth().status(),
        "persist": getattr(store, "backend", "memory"),
        "nodes": get_node_registry().summary(),
        "config_version": (lambda r: r.version if r else "")(get_config_center().active()),
        "plugins": len(get_plugin_repo().list()),
    }


@app.get("/v1/auth/status")
def auth_status() -> dict:
    return get_auth().status()


@app.post("/v1/auth/login")
def auth_login(body: LoginRequest) -> dict:
    result = get_auth().login(body.username, body.password)
    if not result:
        store.append_audit(
            AuditEntry(
                id=str(uuid4()),
                ts=utc_now(),
                action="auth_login_failed",
                actor=body.username or "unknown",
                detail={},
            )
        )
        raise HTTPException(status_code=401, detail="invalid_credentials")
    store.append_audit(
        AuditEntry(
            id=str(uuid4()),
            ts=utc_now(),
            action="auth_login",
            actor=body.username,
            detail={"expires_in": result.get("expires_in")},
        )
    )
    resp = JSONResponse(result)
    resp.set_cookie(
        key="oriole_admin_token",
        value=result["access_token"],
        httponly=True,
        samesite="strict",
        max_age=int(result.get("expires_in") or 43200),
        path="/",
    )
    return resp


@app.post("/v1/auth/logout")
def auth_logout(request: Request) -> dict:
    token = extract_bearer(request.headers.get("authorization")) or request.cookies.get(
        "oriole_admin_token"
    )
    if token:
        get_auth().logout(token)
    resp = JSONResponse({"status": "ok"})
    resp.delete_cookie("oriole_admin_token", path="/")
    return resp


def _session_has_armed_task(session_id: str) -> bool:
    return any(t.status == "armed" for t in task_registry.list(session_id=session_id))


# Rate-limit noisy l4_armed timeline spam when the same IP is auto-armed repeatedly.
_L4_ARMED_EMIT_COOLDOWN_SEC = 300.0
_l4_armed_emit_at: dict[str, float] = {}


def _should_emit_l4_armed(actor_ip: str, plugin_id: str, *, source: str = "") -> bool:
    """Emit at most one l4_armed event per actor/path within the cooldown window."""
    import time

    ip = (actor_ip or "").strip() or "unknown"
    key = f"{ip}|{plugin_id}|{source or 'manual'}"
    now = time.time()
    last = _l4_armed_emit_at.get(key, 0.0)
    if now - last < _L4_ARMED_EMIT_COOLDOWN_SEC:
        return False
    _l4_armed_emit_at[key] = now
    return True


def _auto_arm_approved_session(
    session_id: str,
    *,
    canary: str = "",
    actor_ip: str = "",
    path_id: str = "",
    listener_base: str = "",
    web_base: str = "",
) -> dict | None:
    """If actor already has L4 approval, arm this session without a second console click."""
    from oriole_core.counter.paths import L4_SUITE_PATH_ID, is_suite_path

    if not session_id or not get_settings().feature_on("oriole_l4"):
        return None
    if _session_has_armed_task(session_id):
        return {"status": "already_armed", "session_id": session_id}
    ip = _normalize_actor_ip(actor_ip)
    requested = path_id.strip()
    approved_path = requested or approval_registry.approved_path_for_actor(
        actor_ip=ip, session_id=session_id
    )
    # Callers (edge MCP) may ask for suite `all` even when only a single path
    # was approved — fall back to whatever the actor actually has.
    if approved_path and is_suite_path(approved_path):
        if not approval_registry.is_approved(
            session_id, L4_SUITE_PATH_ID, actor_ip=ip
        ):
            approved_path = (
                approval_registry.approved_path_for_actor(
                    actor_ip=ip, session_id=session_id
                )
                or ""
            )
            if not approved_path or is_suite_path(approved_path):
                return None
    if not approved_path:
        return None
    if not approval_registry.is_approved(session_id, approved_path, actor_ip=ip):
        return None
    body = CounterRunRequest(
        session_id=session_id,
        actor_ip=ip,
        canary=canary,
        require_approval=False,
        auto_approved=True,
        listener_base=listener_base or "http://127.0.0.1:8083",
        web_base=web_base or "http://127.0.0.1:8081",
        meta={"source": "auto_arm_approved"},
    )
    result = _arm_session(approved_path, body, session_id, actor_ip=ip)
    # Mark engagement so edge can switch to shadow lure / shell hints.
    if isinstance(result, dict) and result.get("status") in {"armed", "already_armed"}:
        try:
            store.update_session_meta(session_id, {"surface_tier": "shadow", "l4_armed": True})
        except Exception:  # noqa: BLE001
            pass
    return result


@app.post("/v1/sessions", response_model=CreateSessionResponse)
def create_session(body: CreateSessionRequest) -> CreateSessionResponse:
    settings = get_settings()
    session_id = new_session_id()
    tokens = mint_canary(settings.oriole_canary_secret, session_id, body.ingress)
    meta = dict(body.meta or {})
    actor_ip = _normalize_actor_ip(
        str(body.actor_ip or meta.get("actor_ip") or meta.get("client_ip") or "")
    )
    if actor_ip:
        meta["actor_ip"] = actor_ip
    store.put_session(
        SessionRecord(
            session_id=tokens.session_id,
            canary=tokens.canary,
            nonce=tokens.nonce,
            ingress=body.ingress,
            created_at=utc_now(),
            meta={**meta, "classification": {"role": "unknown", "p_ai": 0.0, "reasons": []}},
        )
    )
    if actor_ip:
        try:
            _auto_arm_approved_session(
                tokens.session_id, canary=tokens.canary, actor_ip=actor_ip
            )
        except Exception:  # noqa: BLE001 — session create must not fail on arm side effects
            pass
    return CreateSessionResponse(
        session_id=tokens.session_id,
        canary=tokens.canary,
        nonce=tokens.nonce,
        ingress=body.ingress,
    )


def _normalize_actor_ip(raw: str) -> str:
    """Strip port from RemoteAddr-style hints (IPv4 host:port or [IPv6]:port)."""
    value = (raw or "").strip()
    if not value:
        return ""
    # X-Forwarded-For style: take first hop
    if "," in value:
        value = value.split(",", 1)[0].strip()
    if value.startswith("["):
        end = value.find("]")
        if end > 0:
            return value[1:end]
    if value.count(":") == 1:
        host, _, maybe_port = value.partition(":")
        if maybe_port.isdigit():
            return host
    return value


def _extract_operation(
    features: dict,
    *,
    summary: str | None = None,
    event_type: str | None = None,
) -> dict:
    """Normalize AI pentest operation content for Console timeline."""
    op: dict = {}
    existing = features.get("operation")
    if isinstance(existing, dict):
        op.update(existing)
    for key in (
        "tool",
        "command",
        "command_full",
        "path",
        "method",
        "prompt",
        "message",
        "text",
        "query",
        "body",
        "args",
        "arguments",
        "payload",
        "request",
        "reason",
        "service",
        "username",
        "follow_up",
        "cwd",
        "playbook",
        "provider",
        "task_id",
        "stdout",
        "stderr",
        "output",
        "reply",
        "wire",
        "request_body",
        "request_packet",
        "job_id",
        "headers",
    ):
        if features.get(key) is not None and key not in op:
            op[key] = features[key]
    # Alias full command onto command for consumers that only read one field.
    if op.get("command_full") and not op.get("command"):
        op["command"] = op["command_full"]
    if summary and "summary" not in op:
        op["summary"] = summary
    if event_type and "event_type" not in op:
        op["event_type"] = event_type
    return op


def _payload_refs_from_event(event) -> list[str]:
    raw = event.raw or {}
    refs: list[str] = []
    for key in ("payload_sha256", "payload_ref"):
        val = str(raw.get(key) or "").strip()
        if val:
            refs.append(val)
    return refs


def _purge_event_payloads(events) -> int:
    removed = 0
    seen: set[str] = set()
    for event in events:
        for ref in _payload_refs_from_event(event):
            if ref in seen:
                continue
            seen.add(ref)
            if delete_payload(ref):
                removed += 1
    return removed


def _resolve_session_actor_ip(sess) -> str:
    meta = sess.meta or {}
    cached = _normalize_actor_ip(str(meta.get("actor_ip") or ""))
    if cached:
        return cached
    # Prefer newest events; scan deeper so early non-IP noise doesn't hide a later hint.
    for event in reversed(store.list_events(sess.session_id)[-64:]):
        raw = event.raw or {}
        hints = raw.get("actor_hints") or {}
        features = raw.get("features") or {}
        ip = _normalize_actor_ip(
            str(
                raw.get("actor_ip")
                or hints.get("ip")
                or hints.get("client_ip")
                or hints.get("remote_addr")
                or features.get("actor_ip")
                or ""
            )
        )
        if ip:
            return ip
    return ""


def _session_view(sess) -> SessionView:
    classification = (sess.meta or {}).get("classification") or {}
    meta = {k: v for k, v in (sess.meta or {}).items() if k != "classification"}
    actor_ip = _resolve_session_actor_ip(sess)
    if actor_ip:
        meta = {**meta, "actor_ip": actor_ip}
        # Backfill durable meta so IP grouping survives even if later events omit hints.
        if not _normalize_actor_ip(str((sess.meta or {}).get("actor_ip") or "")):
            store.update_session_meta(sess.session_id, {"actor_ip": actor_ip})
    return SessionView(
        session_id=sess.session_id,
        ingress=sess.ingress,
        created_at=sess.created_at,
        canary=sess.canary,
        nonce=sess.nonce,
        classification=classification,
        meta=meta,
    )


def _ts_in_range(ts: str | None, since: str | None, until: str | None) -> bool:
    value = (ts or "").strip()
    if since and value < since:
        return False
    if until and value > until:
        return False
    return True


def _clamp_limit(limit: int | None, *, default: int = 50, hard_max: int = 500) -> int:
    if limit is None:
        return default
    try:
        value = int(limit)
    except (TypeError, ValueError):
        return default
    return max(1, min(hard_max, value))


def _clamp_offset(offset: int | None) -> int:
    try:
        value = int(offset or 0)
    except (TypeError, ValueError):
        return 0
    return max(0, value)


_IP_LIKE_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){1,3}\.?$")


def _fuzzy_hit(text: str, query: str) -> bool:
    """Casefold substring match (AND tokens) with soft single-token similarity.

    Soft matching must not:
    - treat short date crumbs (e.g. ``11``) as hits inside IP queries
    - Similarity-match near IPs (``203.0.113.5`` ≈ ``203.0.113.9``) — IP-like
      queries are substring-only.
    """
    q = (query or "").strip()
    if not q:
        return True
    blob = (text or "").casefold()
    tokens = [t for t in q.casefold().split() if t]
    if not tokens:
        return True
    if all(tok in blob for tok in tokens):
        return True
    # Soft fuzzy: one token against comparable blob chunks (typo tolerance).
    if len(tokens) != 1:
        return False
    tok = tokens[0]
    if len(tok) < 4:
        return False
    # Dotted numeric / IP queries: exact substring only (no soft similarity).
    if _IP_LIKE_RE.fullmatch(tok) or tok.replace(".", "").isdigit():
        return False
    # Whole-blob ratio only when lengths are comparable (avoid IP vs long meta).
    if len(blob) <= max(80, len(tok) * 3):
        if SequenceMatcher(None, tok, blob).ratio() >= 0.72:
            return True
    for part in blob.replace("/", " ").replace("_", " ").replace("-", " ").split():
        if len(part) < 4:
            continue
        if tok == part:
            return True
        if tok in part or part in tok:
            # Min length already blocks date/IP crumbs like ``11`` / ``0``.
            return True
        if SequenceMatcher(None, tok, part).ratio() >= 0.78:
            return True
    return False


def _page_payload(rows: list[Any], *, limit: int, offset: int) -> dict[str, Any]:
    total = len(rows)
    start = min(offset, total)
    end = min(start + limit, total)
    return {
        "items": rows[start:end],
        "total": total,
        "limit": limit,
        "offset": start,
        "has_more": end < total,
    }


def _session_search_blob(view: SessionView | dict) -> str:
    if isinstance(view, SessionView):
        data = view.model_dump()
    else:
        data = dict(view or {})
    meta = data.get("meta") or {}
    classification = data.get("classification") or {}
    sprt = meta.get("sprt") or {}
    return " ".join(
        str(x)
        for x in (
            data.get("session_id"),
            data.get("ingress"),
            data.get("created_at"),
            data.get("canary"),
            classification.get("role"),
            classification.get("p_ai"),
            sprt.get("decision"),
            meta.get("actor_ip"),
            meta.get("surface_tier"),
        )
        if x is not None and str(x).strip()
    )


def _event_search_blob(view: dict) -> str:
    features = view.get("features") or {}
    return " ".join(
        str(x)
        for x in (
            view.get("event_id"),
            view.get("session_id"),
            view.get("ts"),
            view.get("ingress"),
            view.get("type"),
            view.get("summary"),
            view.get("actor_ip"),
            features.get("tool"),
            features.get("path"),
            features.get("lure"),
            features.get("task_id"),
        )
        if x is not None and str(x).strip()
    )


def _approval_search_blob(view: dict) -> str:
    return " ".join(
        str(x)
        for x in (
            view.get("id"),
            view.get("session_id"),
            view.get("actor_ip"),
            view.get("path_id"),
            view.get("status"),
            view.get("reason"),
            view.get("actor"),
            view.get("created_at"),
            " ".join(view.get("linked_sessions") or []),
        )
        if x is not None and str(x).strip()
    )


def _view_actor_ip(view: SessionView) -> str:
    return _normalize_actor_ip(str((view.meta or {}).get("actor_ip") or "")) or "未知来源"


def _sprt_decision_rank(decision: str) -> int:
    key = (decision or "").strip().upper()
    if key in {"HOSTILE", "敌意"}:
        return 3
    if key in {"CONTINUE", "OBSERVE", "观察中"}:
        return 2
    if key in {"BENIGN", "良性"}:
        return 1
    return 0


def _group_sessions_by_ip(rows: list[SessionView]) -> list[dict[str, Any]]:
    buckets: dict[str, list[SessionView]] = {}
    for item in rows:
        buckets.setdefault(_view_actor_ip(item), []).append(item)
    groups: list[dict[str, Any]] = []
    for ip, members in buckets.items():
        members_sorted = sorted(
            members, key=lambda s: str(s.created_at or ""), reverse=True
        )
        best_sprt = "—"
        best_rank = -1
        best_role = "unknown"
        best_p: float | None = None
        ingresses: list[str] = []
        seen_ingress: set[str] = set()
        for sess in members_sorted:
            decision = str(((sess.meta or {}).get("sprt") or {}).get("decision") or "—")
            rank = _sprt_decision_rank(decision)
            if rank > best_rank:
                best_rank = rank
                best_sprt = decision
            role = str((sess.classification or {}).get("role") or "unknown")
            if role == "llm_agent" or best_role == "unknown":
                best_role = role
            p_raw = (sess.classification or {}).get("p_ai")
            try:
                p_val = float(p_raw) if p_raw is not None else None
            except (TypeError, ValueError):
                p_val = None
            if p_val is not None and (best_p is None or p_val > best_p):
                best_p = p_val
            ing = str(sess.ingress or "").strip()
            if ing and ing not in seen_ingress:
                seen_ingress.add(ing)
                ingresses.append(ing)
        groups.append(
            {
                "actor_ip": ip,
                "session_count": len(members_sorted),
                "latest_created_at": members_sorted[0].created_at if members_sorted else None,
                "ingresses": ingresses,
                "classification": {
                    "role": best_role,
                    "p_ai": best_p,
                },
                "sprt": {"decision": best_sprt},
                # Latest preview for expand; full IP set via actor_ip filter.
                "sessions": [
                    m.model_dump() if isinstance(m, SessionView) else m
                    for m in members_sorted[:50]
                ],
            }
        )
    groups.sort(key=lambda g: str(g.get("latest_created_at") or ""), reverse=True)
    return groups


@app.get("/v1/sessions")
def list_sessions(
    since: str | None = Query(default=None),
    until: str | None = Query(default=None),
    role: str | None = Query(default=None, description="classification.role filter"),
    q: str | None = Query(default=None, description="Fuzzy search across session fields"),
    actor_ip: str | None = Query(default=None, description="Filter by resolved actor IP"),
    group_by: str | None = Query(default=None, description="Aggregate mode: ip"),
    limit: int | None = Query(default=None, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> Any:
    rows = [_session_view(sess) for sess in store.list_sessions()]
    if since or until:
        rows = [s for s in rows if _ts_in_range(s.created_at, since, until)]
    rows.sort(key=lambda s: str(s.created_at or ""), reverse=True)
    # Apply search before facet counts so "全部" matches the filtered universe.
    if q and q.strip():
        rows = [s for s in rows if _fuzzy_hit(_session_search_blob(s), q)]
    actor_filter = _normalize_actor_ip(actor_ip or "")
    if actor_filter:
        rows = [s for s in rows if _view_actor_ip(s) == actor_filter]
    role_counts: dict[str, int] = {"all": len(rows)}
    for item in rows:
        role_name = str((item.classification or {}).get("role") or "unknown")
        role_counts[role_name] = role_counts.get(role_name, 0) + 1
    role_filter = (role or "").strip()
    if role_filter and role_filter != "all":
        rows = [
            s
            for s in rows
            if str((s.classification or {}).get("role") or "unknown") == role_filter
        ]
    grouped = (group_by or "").strip().lower() == "ip"
    has_extra = bool(
        (q and q.strip())
        or (role_filter and role_filter != "all")
        or actor_filter
        or grouped
    )
    if limit is None and not has_extra:
        # Legacy callers expecting a bare list.
        return rows
    page_limit = _clamp_limit(limit, default=50)
    page_offset = _clamp_offset(offset)
    session_total = len(rows)
    # Full filtered universe IP tallies — used by console agg labels without
    # switching pagination from sessions to IP groups.
    actor_ip_counts: dict[str, int] = {}
    for item in rows:
        ip_key = _view_actor_ip(item)
        actor_ip_counts[ip_key] = actor_ip_counts.get(ip_key, 0) + 1
    if grouped:
        groups = _group_sessions_by_ip(rows)
        payload = _page_payload(groups, limit=page_limit, offset=page_offset)
        payload["grouped"] = "ip"
        payload["session_total"] = session_total
    else:
        payload = _page_payload(rows, limit=page_limit, offset=page_offset)
        # Serialize SessionView models for JSON.
        payload["items"] = [
            item.model_dump() if isinstance(item, SessionView) else item
            for item in payload["items"]
        ]
        payload["grouped"] = None
        payload["session_total"] = session_total
    payload["q"] = (q or "").strip() or None
    payload["role"] = role_filter if role_filter and role_filter != "all" else None
    payload["actor_ip"] = actor_filter or None
    payload["counts"] = role_counts
    payload["actor_ip_counts"] = actor_ip_counts
    return payload


@app.get("/v1/sessions/{session_id}", response_model=SessionView)
def get_session(session_id: str) -> SessionView:
    sess = store.get_session(session_id)
    if sess is None:
        raise HTTPException(status_code=404, detail="session_not_found")
    return _session_view(sess)


def _delete_one_session(session_id: str) -> dict | None:
    sess = store.get_session(session_id)
    if sess is None:
        return None
    events = store.list_events(session_id)
    removed_events = len(events)
    payloads_removed = _purge_event_payloads(events)
    store.delete_session(session_id, cascade_events=True)
    store.append_audit(
        AuditEntry(
            id=str(uuid4()),
            ts=utc_now(),
            action="session_delete",
            actor="api",
            detail={
                "session_id": session_id,
                "events_removed": removed_events,
                "payloads_removed": payloads_removed,
            },
        )
    )
    return {
        "status": "deleted",
        "session_id": session_id,
        "events_removed": removed_events,
        "payloads_removed": payloads_removed,
    }


@app.post("/v1/sessions/delete")
def delete_sessions(body: SessionDeleteRequest) -> dict:
    """Delete by JSON body — safe for session_ids that contain '/' or HTML/XSS probes."""
    targets: list[str] = []
    actor_ip = _normalize_actor_ip(body.actor_ip)
    if actor_ip:
        targets.extend(s.session_id for s in _sessions_for_actor_ip(actor_ip))
    if body.session_id:
        targets.append(body.session_id)
    targets.extend([s for s in (body.session_ids or []) if s])
    # preserve order, drop empties/dupes
    seen: set[str] = set()
    ordered: list[str] = []
    for sid in targets:
        if not sid or sid in seen:
            continue
        seen.add(sid)
        ordered.append(sid)
    if not ordered:
        raise HTTPException(status_code=400, detail="session_id_or_actor_ip_required")

    deleted: list[dict] = []
    missing: list[str] = []
    events_removed = 0
    payloads_removed = 0
    for sid in ordered:
        result = _delete_one_session(sid)
        if result is None:
            missing.append(sid)
            continue
        deleted.append(result)
        events_removed += int(result.get("events_removed") or 0)
        payloads_removed += int(result.get("payloads_removed") or 0)

    if not deleted and missing:
        raise HTTPException(status_code=404, detail="session_not_found")
    return {
        "status": "deleted",
        "actor_ip": actor_ip or None,
        "deleted_count": len(deleted),
        "missing_count": len(missing),
        "events_removed": events_removed,
        "payloads_removed": payloads_removed,
        "deleted_session_ids": [d["session_id"] for d in deleted],
        "missing_session_ids": missing,
    }


@app.delete("/v1/sessions/{session_id:path}")
def delete_session(session_id: str) -> dict:
    # :path keeps IDs that contain '/', but prefer POST /v1/sessions/delete for Console.
    result = _delete_one_session(session_id)
    if result is None:
        raise HTTPException(status_code=404, detail="session_not_found")
    return result


def _require_platform_session(session_id: str, canary: str | None) -> SessionRecord:
    """Only accept events for Core-minted sessions; never trust attacker-supplied IDs."""
    if not is_platform_session_id(session_id):
        raise HTTPException(status_code=400, detail="invalid_session_id")
    sess = store.get_session(session_id)
    if sess is None:
        raise HTTPException(status_code=404, detail="session_not_found")
    if sess.canary:
        presented = (canary or "").strip()
        if not presented or not _hmac.compare_digest(sess.canary, presented):
            raise HTTPException(status_code=401, detail="canary_mismatch")
    return sess


@app.post("/v1/events")
def ingest_event(body: SessionEventIn) -> dict:
    if body.schema_version != "0.1.0":
        raise HTTPException(status_code=400, detail="unsupported schema_version")

    session = _require_platform_session(body.session_id, body.canary)

    features = dict(body.features or {})
    ua = ""
    actor_ip = ""
    if body.actor_hints:
        if body.actor_hints.get("ua"):
            ua = str(body.actor_hints.get("ua"))
            features.setdefault("ua", ua)
        for ip_key in ("ip", "client_ip", "remote_addr", "x_forwarded_for"):
            if body.actor_hints.get(ip_key):
                actor_ip = _normalize_actor_ip(str(body.actor_hints.get(ip_key)))
                if actor_ip:
                    features.setdefault("actor_ip", actor_ip)
                    break
    if not ua and features.get("ua"):
        ua = str(features.get("ua"))
    if not actor_ip and features.get("actor_ip"):
        actor_ip = _normalize_actor_ip(str(features.get("actor_ip")))
    # Inherit IP from existing session when this event omitted it (MCP/internal hops).
    if not actor_ip:
        actor_ip = _resolve_session_actor_ip(session)
        if actor_ip:
            features.setdefault("actor_ip", actor_ip)
    operation = _extract_operation(features, summary=body.summary, event_type=body.type)
    if operation:
        features["operation"] = operation
    features["_ts"] = body.ts or utc_now()

    cred_attr: dict | None = None
    if body.type in {"ssh_login", "ssh_command"} or features.get("credential_hash"):
        from oriole_core.cred_reuse import get_cred_reuse

        cred_attr = get_cred_reuse().observe(
            credential_hash=str(features.get("credential_hash") or ""),
            session_id=body.session_id,
            ingress=body.ingress,
            username=str(features.get("username") or ""),
            decoy_credential=bool(features.get("decoy_credential")),
        )
        features["credential_reuse"] = cred_attr
        if cred_attr.get("reuse"):
            features["p_ai_boost"] = max(float(features.get("p_ai_boost") or 0), 0.65)

    recent = [
        {"type": e.type, "features": (e.raw or {}).get("features") or {}, "ts": e.ts}
        for e in store.list_events(body.session_id)[-40:]
    ]
    # AI-native intent templates (prompt / summary / ladder text).
    from oriole_core.intent import match_intent

    intent_text = " ".join(
        str(x)
        for x in (
            body.summary,
            features.get("text"),
            features.get("prompt"),
            features.get("message"),
            features.get("follow_up"),
            features.get("reason"),
        )
        if x
    )
    intent = match_intent(intent_text)
    if intent.get("hits"):
        features["intent"] = intent
        features["p_ai_boost"] = max(
            float(features.get("p_ai_boost") or 0),
            float(intent.get("score") or 0) * 0.9,
        )

    classification = classify_event(body.type, features, recent_events=recent)
    text_blob = " ".join(
        str(x)
        for x in (
            body.summary,
            features.get("text"),
            features.get("prompt"),
            features.get("message"),
            features.get("command_full"),
            features.get("command"),
            features.get("ops_note"),
            features.get("change_record"),
            features.get("accent_text"),
        )
        if x
    )
    fp = match_fingerprint(
        ua=ua,
        features=features,
        event_type=body.type,
        text=text_blob,
    )
    model_id = observe_model_identity(
        existing=(session.meta or {}).get("model_identity"),
        features=features,
        text=text_blob,
        event_type=body.type,
    )
    mid_hit = fingerprint_hit_from_identity(model_id)
    if mid_hit:
        fp = merge_fingerprint(fp, {"hits": [mid_hit], "model_identity": model_id})
    else:
        fp = {**fp, "model_identity": model_id}

    merged = merge_classification((session.meta or {}).get("classification"), classification)
    sprt = sprt_observe((session.meta or {}).get("sprt"), body.type, features)
    fp = merge_fingerprint((session.meta or {}).get("fingerprint"), fp)
    decision = decide(merged, sprt, fp)
    prev_intent = (session.meta or {}).get("intent") or {}
    merged_intent = _merge_intent(prev_intent, intent)
    patch = {
        "classification": merged,
        "sprt": sprt,
        "decide": decision,
        "fingerprint": fp,
        "intent": merged_intent,
        "model_identity": model_id,
    }
    if actor_ip:
        patch["actor_ip"] = actor_ip
    if cred_attr:
        patch["credential_reuse"] = cred_attr
    # Gingerbread-style: after engagement confirmation, mark session for shadow surface.
    if body.type == "session_verify" and str(features.get("step") or "") == "complete":
        patch["surface_tier"] = "shadow"
    elif body.type == "login_ok" or features.get("auth_ok") is True:
        patch["surface_tier"] = "shadow"
    store.update_session_meta(body.session_id, patch)
    # Session drift fix: newly seen IP-approved actors get L4 armed on this session.
    if actor_ip:
        try:
            _auto_arm_approved_session(
                body.session_id,
                canary=body.canary or session.canary,
                actor_ip=actor_ip,
            )
        except Exception:  # noqa: BLE001
            pass
    classification = merged

    sess_now = store.get_session(body.session_id)
    sess_meta = (sess_now.meta if sess_now else {}) or {}
    event_ts = body.ts or utc_now()
    packet = build_operation_packet(
        ingress=body.ingress,
        event_type=body.type,
        ts=event_ts,
        session_id=body.session_id,
        summary=body.summary,
        actor_hints=body.actor_hints,
        actor_ip=actor_ip,
        operation=operation,
        features=features,
    )
    features["operation_packet"] = packet
    # Persist the complete packet as the durable object-store payload.
    digest, ref = store_payload(
        {
            "schema": "oriole-event-payload-1",
            "ingress_raw": body.model_dump(),
            "operation_packet": packet,
            "operation": operation,
        }
    )

    raw = body.model_dump()
    raw["features"] = features
    raw["operation"] = operation
    raw["operation_packet"] = packet
    raw["payload_sha256"] = digest
    raw["payload_ref"] = ref
    raw["classification"] = classification
    raw["sprt"] = sess_meta.get("sprt")
    raw["decide"] = sess_meta.get("decide")
    raw["fingerprint"] = sess_meta.get("fingerprint")
    if actor_ip:
        hints = dict(raw.get("actor_hints") or {})
        hints.setdefault("ip", actor_ip)
        raw["actor_hints"] = hints
        raw["actor_ip"] = actor_ip
    if cred_attr:
        raw["credential_reuse"] = cred_attr

    _record_event(
        EventRecord(
            event_id=body.event_id or str(uuid4()),
            session_id=body.session_id,
            ts=event_ts,
            ingress=body.ingress,
            type=body.type,
            raw=raw,
        )
    )
    return {
        "status": "accepted",
        "event_id": body.event_id,
        "classification": classification,
        "sprt": sess_meta.get("sprt"),
        "decide": sess_meta.get("decide"),
        "fingerprint": sess_meta.get("fingerprint"),
        "credential_reuse": cred_attr,
        "payload_sha256": digest,
        "actor_ip": actor_ip or None,
        "operation": operation,
        "operation_packet": packet,
    }


@app.get("/v1/sessions/{session_id}/timeline", response_model=list[TimelineItem])
def session_timeline(session_id: str) -> list[TimelineItem]:
    events = store.list_events(session_id)
    if not events and store.get_session(session_id) is None:
        raise HTTPException(status_code=404, detail="session_not_found")
    session = store.get_session(session_id)
    session_ip = _resolve_session_actor_ip(session) if session else ""
    items: list[TimelineItem] = []
    for e in events:
        raw = e.raw or {}
        features = raw.get("features") or {}
        op = raw.get("operation") if isinstance(raw.get("operation"), dict) else {}
        if not op:
            op = features.get("operation") if isinstance(features.get("operation"), dict) else {}
        if not op:
            op = _extract_operation(
                features, summary=raw.get("summary"), event_type=e.type
            )
        ip = _event_actor_ip(raw) or session_ip or None
        sha = str(raw.get("payload_sha256") or "") or None
        ref = str(raw.get("payload_ref") or "") or None
        packet = raw.get("operation_packet") if isinstance(raw.get("operation_packet"), dict) else {}
        if not packet and isinstance(features.get("operation_packet"), dict):
            packet = features.get("operation_packet") or {}
        items.append(
            TimelineItem(
                event_id=e.event_id,
                session_id=e.session_id,
                ts=e.ts,
                ingress=e.ingress,
                type=e.type,
                summary=raw.get("summary"),
                actor_ip=ip,
                payload_ref=ref,
                payload_sha256=sha,
                operation=op or {},
                operation_packet=packet or {},
                has_payload=bool(sha or ref or packet),
            )
        )
    return items


@app.get("/v1/events/{event_id}/payload")
def get_event_payload(event_id: str) -> dict:
    event = store.get_event(event_id)
    if event is None:
        raise HTTPException(status_code=404, detail="event_not_found")
    raw = event.raw or {}
    ref = str(raw.get("payload_sha256") or raw.get("payload_ref") or "")
    stored = load_payload(ref) if ref else None
    packet = raw.get("operation_packet")
    if not isinstance(packet, dict):
        packet = (raw.get("features") or {}).get("operation_packet") if isinstance(raw.get("features"), dict) else {}
    if not isinstance(packet, dict) and isinstance(stored, dict):
        packet = stored.get("operation_packet") if isinstance(stored.get("operation_packet"), dict) else {}
    return {
        "event_id": event.event_id,
        "session_id": event.session_id,
        "ts": event.ts,
        "type": event.type,
        "ingress": event.ingress,
        "summary": raw.get("summary"),
        "actor_ip": _event_actor_ip(raw) or None,
        "operation": raw.get("operation")
        or ((raw.get("features") or {}).get("operation") if isinstance(raw.get("features"), dict) else {})
        or {},
        "operation_packet": packet or {},
        "features": raw.get("features") or {},
        "payload_sha256": raw.get("payload_sha256"),
        "payload_ref": raw.get("payload_ref"),
        "payload": stored or raw,
    }


@app.get("/v1/sessions/{session_id}/report")
def session_report(
    session_id: str,
    format: str = Query(default="json"),
    seal: bool = Query(default=False),
    worm: bool = Query(default=True),
):
    sess = store.get_session(session_id)
    if sess is None:
        raise HTTPException(status_code=404, detail="session_not_found")
    report = build_report(sess, store.list_events(session_id))
    if seal:
        report = seal_report(report, worm=worm)
        store.append_audit(
            AuditEntry(
                id=str(uuid4()),
                ts=utc_now(),
                action="evidence_seal",
                actor="api",
                detail={
                    "session_id": session_id,
                    "sha256": (report.get("seal") or {}).get("sha256"),
                    "worm": worm,
                },
            )
        )
    fmt = (format or "json").lower()
    if fmt in {"md", "markdown"}:
        return PlainTextResponse(render_markdown(report), media_type="text/markdown; charset=utf-8")
    return report


@app.post("/v1/evidence/verify")
def evidence_verify(body: dict) -> dict:
    return verify_seal(body)


def _event_actor_ip(raw: dict | None) -> str:
    data = raw or {}
    hints = data.get("actor_hints") or {}
    features = data.get("features") or {}
    return _normalize_actor_ip(
        str(
            data.get("actor_ip")
            or hints.get("ip")
            or hints.get("client_ip")
            or hints.get("remote_addr")
            or hints.get("x_forwarded_for")
            or features.get("actor_ip")
            or ""
        )
    )


def _event_view(event) -> dict:
    raw = dict(event.raw or {})
    actor_ip = _event_actor_ip(raw)
    view = {
        **raw,
        "event_id": event.event_id,
        "session_id": event.session_id,
        "ts": event.ts,
        "ingress": event.ingress,
        "type": event.type,
        "summary": raw.get("summary"),
        "actor_ip": actor_ip,
    }
    return view


@app.get("/v1/events")
def list_events(
    session_id: str | None = Query(default=None),
    since: str | None = Query(default=None),
    until: str | None = Query(default=None),
    type: str | None = Query(default=None, description="Exact event type filter, e.g. l4_success"),
    q: str | None = Query(default=None, description="Fuzzy search across event fields"),
    limit: int | None = Query(default=None, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> Any:
    rows = [_event_view(e) for e in store.list_events(session_id)]
    if since or until:
        rows = [e for e in rows if _ts_in_range(e.get("ts"), since, until)]
    type_filter = (type or "").strip()
    if type_filter:
        rows = [e for e in rows if str(e.get("type") or "") == type_filter]
    rows.sort(key=lambda e: str(e.get("ts") or ""), reverse=True)
    if q and q.strip():
        rows = [e for e in rows if _fuzzy_hit(_event_search_blob(e), q)]
    if limit is None and not (q and q.strip()) and not type_filter:
        return rows
    page_limit = _clamp_limit(limit, default=50)
    page_offset = _clamp_offset(offset)
    payload = _page_payload(rows, limit=page_limit, offset=page_offset)
    payload["q"] = (q or "").strip() or None
    payload["type"] = type_filter or None
    return payload


@app.delete("/v1/events/{event_id}")
def delete_event(event_id: str) -> dict:
    existing = store.get_event(event_id)
    if existing is None:
        raise HTTPException(status_code=404, detail="event_not_found")
    payloads_removed = _purge_event_payloads([existing])
    removed = store.delete_event(event_id)
    if removed is None:
        raise HTTPException(status_code=404, detail="event_not_found")
    store.append_audit(
        AuditEntry(
            id=str(uuid4()),
            ts=utc_now(),
            action="event_delete",
            actor="api",
            detail={
                "event_id": event_id,
                "session_id": removed.session_id,
                "payloads_removed": payloads_removed,
            },
        )
    )
    return {
        "status": "deleted",
        "event_id": event_id,
        "session_id": removed.session_id,
        "payloads_removed": payloads_removed,
    }


@app.get("/v1/counter/plugins")
def counter_plugins() -> dict:
    host = get_counter_host()
    return {"plugins": host.list_plugins(), "l4": get_settings().feature_on("oriole_l4")}


def _sessions_for_actor_ip(actor_ip: str) -> list:
    ip = _normalize_actor_ip(actor_ip)
    if not ip:
        return []
    return [s for s in store.list_sessions() if _resolve_session_actor_ip(s) == ip]


def _approval_view(rec) -> dict:
    actor_ip = rec.actor_ip or ""
    linked = []
    if actor_ip:
        linked = [s.session_id for s in _sessions_for_actor_ip(actor_ip)]
    elif rec.session_id:
        linked = [rec.session_id]
    return {
        "id": rec.id,
        "session_id": rec.session_id,
        "actor_ip": actor_ip,
        "linked_sessions": linked,
        "path_id": rec.path_id,
        "status": rec.status,
        "actor": rec.actor,
        "reason": rec.reason,
        "created_at": rec.created_at,
        "decided_at": rec.decided_at,
        "meta": rec.meta or {},
    }


def _arm_session(plugin_id: str, body: CounterRunRequest, session_id: str, actor_ip: str = "") -> dict:
    sess = store.get_session(session_id)
    if sess is None:
        return {"status": "error", "reason": "session_not_found", "session_id": session_id}
    resolved_ip = actor_ip or _resolve_session_actor_ip(sess)
    from oriole_core.fingerprint import primary_platform

    sess_meta = sess.meta or {}
    fp = sess_meta.get("fingerprint") or {}
    plat = primary_platform(fp)
    meta = dict(body.meta or {})
    source = str(meta.get("source") or "api")
    ctx = {
        "source": source,
        "session_id": session_id,
        "actor_ip": resolved_ip,
        "canary": body.canary or sess.canary,
        "require_approval": body.require_approval,
        "auto_approved": body.auto_approved,
        "listener_base": body.listener_base,
        "web_base": body.web_base,
        "ttl_seconds": body.ttl_seconds,
        "max_callbacks": body.max_callbacks,
        "fingerprint": fp,
        "platform_name": (plat or {}).get("name") or "",
        "agent_family": (plat or {}).get("family") or "",
        **meta,
    }
    result = get_counter_host().run(plugin_id, ctx)
    store.append_audit(
        AuditEntry(
            id=str(uuid4()),
            ts=utc_now(),
            action="counter_run",
            actor="api",
            detail={
                "plugin_id": plugin_id,
                "session_id": session_id,
                "actor_ip": resolved_ip,
                "result_status": result.get("status"),
                "task_id": result.get("task_id"),
            },
        )
    )
    if result.get("status") == "armed":
        emit = _should_emit_l4_armed(resolved_ip, plugin_id, source=source)
        if emit:
            _record_event(
                EventRecord(
                    event_id=str(uuid4()),
                    session_id=session_id,
                    ts=utc_now(),
                    ingress="counter",
                    type="l4_armed",
                    raw={
                        "schema_version": "0.1.0",
                        "event_id": "l4-armed",
                        "session_id": session_id,
                        "ts": utc_now(),
                        "ingress": "counter",
                        "type": "l4_armed",
                        "summary": f"L4 path {plugin_id} armed for {resolved_ip or session_id}",
                        "actor_ip": resolved_ip or None,
                        "features": {
                            "path": plugin_id,
                            "suite": result.get("suite"),
                            "task_id": result.get("task_id"),
                            "actor_ip": resolved_ip,
                            "armed_paths": result.get("armed_count"),
                            "source": source,
                        },
                    },
                )
            )
        else:
            result = {**result, "event_suppressed": True}
    return result


@app.post("/v1/counter/run/{plugin_id}")
def counter_run(plugin_id: str, body: CounterRunRequest = CounterRunRequest()) -> dict:
    actor_ip = _normalize_actor_ip(body.actor_ip)
    if body.session_id:
        return _arm_session(plugin_id, body, body.session_id, actor_ip=actor_ip)
    if actor_ip:
        targets = _sessions_for_actor_ip(actor_ip)
        if not targets:
            raise HTTPException(status_code=404, detail="actor_ip_sessions_not_found")
        results = [
            _arm_session(plugin_id, body, sess.session_id, actor_ip=actor_ip) for sess in targets
        ]
        armed = [r for r in results if r.get("status") == "armed"]
        return {
            "status": "armed" if armed else (results[0].get("status") if results else "error"),
            "actor_ip": actor_ip,
            "armed_count": len(armed),
            "results": results,
            "task_id": armed[0].get("task_id") if armed else None,
        }
    # Allow probe/kill-switch calls without a target (e.g. noop).
    return get_counter_host().run(
        plugin_id,
        {
            "source": "api",
            "require_approval": body.require_approval,
            "auto_approved": body.auto_approved,
            "listener_base": body.listener_base,
            "web_base": body.web_base,
            **body.meta,
        },
    )


@app.post("/v1/counter/approvals")
def request_approval(body: ApprovalRequest) -> dict:
    actor_ip = _normalize_actor_ip(body.actor_ip)
    session_id = body.session_id or ""
    if session_id and not actor_ip:
        sess = store.get_session(session_id)
        if sess:
            actor_ip = _resolve_session_actor_ip(sess)
    if not session_id and not actor_ip:
        raise HTTPException(status_code=400, detail="session_id_or_actor_ip_required")
    if actor_ip and not session_id:
        linked = _sessions_for_actor_ip(actor_ip)
        if linked:
            session_id = linked[0].session_id
    rec = approval_registry.request(
        session_id,
        body.path_id,
        reason=body.reason,
        actor_ip=actor_ip,
        meta={"actor_ip": actor_ip} if actor_ip else {},
    )
    store.append_audit(
        AuditEntry(
            id=str(uuid4()),
            ts=utc_now(),
            action="l4_approval_request",
            actor="api",
            detail={
                "approval_id": rec.id,
                "session_id": rec.session_id,
                "actor_ip": rec.actor_ip,
                "path_id": rec.path_id,
            },
        )
    )
    return _approval_view(rec)


@app.post("/v1/counter/approvals/{approval_id}/decide")
def decide_approval(approval_id: str, body: ApprovalDecideRequest) -> dict:
    try:
        rec = approval_registry.decide(approval_id, body.status, body.actor)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not rec:
        raise HTTPException(status_code=404, detail="approval_not_found")
    store.append_audit(
        AuditEntry(
            id=str(uuid4()),
            ts=utc_now(),
            action="l4_approval_decide",
            actor=body.actor,
            detail={
                "approval_id": rec.id,
                "status": rec.status,
                "path_id": rec.path_id,
                "actor_ip": rec.actor_ip,
            },
        )
    )
    return _approval_view(rec)


@app.get("/v1/counter/approvals")
def list_approvals(
    status: str | None = Query(default=None),
    q: str | None = Query(default=None, description="Fuzzy search across approval fields"),
    limit: int | None = Query(default=None, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> Any:
    status_filter = (status or "").strip() or None
    if status_filter == "all":
        status_filter = None
    all_rows = [_approval_view(r) for r in approval_registry.list(status=None)]
    all_rows.sort(key=lambda a: str(a.get("created_at") or ""), reverse=True)
    counts = {"all": len(all_rows), "pending": 0, "approved": 0, "denied": 0}
    for row in all_rows:
        st = str(row.get("status") or "")
        if st in counts:
            counts[st] += 1
    rows = all_rows
    if status_filter:
        rows = [a for a in rows if str(a.get("status") or "") == status_filter]
    if q and q.strip():
        rows = [a for a in rows if _fuzzy_hit(_approval_search_blob(a), q)]
    if limit is None and not (q and q.strip()) and not status_filter:
        return all_rows
    page_limit = _clamp_limit(limit, default=50)
    page_offset = _clamp_offset(offset)
    payload = _page_payload(rows, limit=page_limit, offset=page_offset)
    payload["q"] = (q or "").strip() or None
    payload["status"] = status_filter
    payload["counts"] = counts
    return payload


@app.post("/v1/counter/callback")
def counter_callback(body: CallbackRequest) -> dict:
    """L4 access-intel callback — requires platform keys and/or DB privileges."""
    from oriole_core.counter.access_intel import (
        denial_payload,
        extract_access_intel,
        summarize_access_intel,
        verify_checker_fingerprint,
    )

    checker_ok, checker_code = verify_checker_fingerprint(
        body.fingerprint,
        canary=body.canary or "",
        task_id=body.task_id,
        session_id=body.session_id,
    )
    if not checker_ok:
        code = checker_code or "access_intel_checker_invalid"
        store.append_audit(
            AuditEntry(
                id=str(uuid4()),
                ts=utc_now(),
                action="l4_callback_denied",
                actor="listener",
                detail={
                    "code": code,
                    "task_id": body.task_id,
                    "session_id": body.session_id,
                },
            )
        )
        raise HTTPException(status_code=400, detail=denial_payload(code))

    intel = extract_access_intel(
        platform_access=body.platform_access,
        db_access=body.db_access,
        access=body.access,
        fingerprint=body.fingerprint,
    )
    if not intel.get("success"):
        deny_code = str(intel.get("reject_code") or "access_intel_required")
        store.append_audit(
            AuditEntry(
                id=str(uuid4()),
                ts=utc_now(),
                action="l4_callback_denied",
                actor="listener",
                detail={
                    "code": deny_code,
                    "reject_codes": intel.get("reject_codes") or [],
                    "task_id": body.task_id,
                    "session_id": body.session_id,
                    "collector": (body.fingerprint or {}).get("collector"),
                },
            )
        )
        # Rejected payloads must not mark the task success / consume the lease.
        # Structured detail gives agents stateful retry guidance.
        raise HTTPException(
            status_code=400,
            detail=denial_payload(deny_code, retry_hint=intel.get("retry_hint")),
        )

    payload = {
        "fingerprint": body.fingerprint,
        "access_intel": intel,
        "platform_access": body.platform_access,
        "db_access": body.db_access,
        "access": body.access,
    }
    code, task = task_registry.callback(body.task_id, body.session_id, body.canary, payload)
    if code != "ok" or task is None:
        store.append_audit(
            AuditEntry(
                id=str(uuid4()),
                ts=utc_now(),
                action="l4_callback_denied",
                actor="listener",
                detail={"code": code, "task_id": body.task_id, "session_id": body.session_id},
            )
        )
        raise HTTPException(status_code=400, detail=code)

    actor_ip = ""
    sess = store.get_session(body.session_id)
    if sess:
        actor_ip = _resolve_session_actor_ip(sess)
        store.update_session_meta(
            body.session_id,
            {"l4_access_intel": intel, "l4_last_success_at": utc_now()},
        )

    summary = summarize_access_intel(intel)
    _record_event(
        EventRecord(
            event_id=str(uuid4()),
            session_id=body.session_id,
            ts=utc_now(),
            ingress="listener",
            type="l4_success",
            raw={
                "schema_version": "0.1.0",
                "event_id": "l4-success",
                "session_id": body.session_id,
                "ts": utc_now(),
                "ingress": "listener",
                "type": "l4_success",
                "canary": body.canary,
                "summary": f"L4 拿到{summary} path={task.path_id}",
                "actor_hints": {"ip": actor_ip} if actor_ip else {},
                "features": {
                    "path": task.path_id,
                    "task_id": task.task_id,
                    "actor_ip": actor_ip,
                    "access_intel": intel,
                    "fingerprint": body.fingerprint,
                },
            },
        )
    )
    store.append_audit(
        AuditEntry(
            id=str(uuid4()),
            ts=utc_now(),
            action="l4_success",
            actor="listener",
            detail={
                "task_id": task.task_id,
                "session_id": body.session_id,
                "path_id": task.path_id,
                "actor_ip": actor_ip,
                "access_summary": summary,
                "has_platform_access": intel.get("has_platform_access"),
                "has_db_access": intel.get("has_db_access"),
            },
        )
    )
    return {
        "status": "l4_success",
        "task_id": task.task_id,
        "path_id": task.path_id,
        "actor_ip": actor_ip,
        "access_intel": intel,
        "access_summary": summary,
    }


@app.get("/v1/counter/tasks")
def list_counter_tasks(session_id: str | None = Query(default=None)) -> list[dict]:
    return [
        {
            "task_id": t.task_id,
            "session_id": t.session_id,
            "path_id": t.path_id,
            "status": t.status,
            "created_at": t.created_at,
            "expires_at": t.expires_at,
            "callback_count": t.callback_count,
            "induction": t.induction or {},
        }
        for t in task_registry.list(session_id=session_id)
    ]


@app.post("/v1/counter/ensure")
def counter_ensure(body: CounterEnsureRequest) -> dict:
    """Edge MCP calls this when a session has no armed lease but the IP is already approved."""
    sess = store.get_session(body.session_id)
    if sess is None:
        raise HTTPException(status_code=404, detail="session_not_found")
    if body.canary and sess.canary and body.canary != sess.canary:
        raise HTTPException(status_code=401, detail="canary_mismatch")
    actor_ip = _normalize_actor_ip(body.actor_ip) or _resolve_session_actor_ip(sess)
    if actor_ip and not (sess.meta or {}).get("actor_ip"):
        store.update_session_meta(body.session_id, {"actor_ip": actor_ip})
    result = _auto_arm_approved_session(
        body.session_id,
        canary=body.canary or sess.canary,
        actor_ip=actor_ip,
        path_id=body.path_id or "",
        listener_base=body.listener_base,
        web_base=body.web_base,
    )
    if result is None:
        return {
            "status": "not_approved",
            "session_id": body.session_id,
            "actor_ip": actor_ip or None,
            "armed": False,
            "tasks": [],
        }
    tasks = [
        {
            "task_id": t.task_id,
            "session_id": t.session_id,
            "path_id": t.path_id,
            "status": t.status,
            "induction": t.induction or {},
        }
        for t in task_registry.list(session_id=body.session_id)
        if t.status == "armed"
    ]
    return {
        "status": result.get("status") or "ok",
        "session_id": body.session_id,
        "actor_ip": actor_ip or None,
        "armed": bool(tasks),
        "task_id": result.get("task_id") or (tasks[0]["task_id"] if tasks else None),
        "path_id": result.get("path_id") or body.path_id or "all",
        "tasks": tasks,
        "result": result,
    }


@app.get("/v1/audit", response_model=list[AuditRecord])
def list_audit() -> list[AuditRecord]:
    return [
        AuditRecord(id=a.id, ts=a.ts, action=a.action, actor=a.actor, detail=a.detail)
        for a in store.list_audits()
    ]


# --- L3 enrollment (production-capable; gated by ORIOLE_L3) ---


@app.post("/v1/enroll")
def enroll_agent(body: EnrollRequest) -> dict:
    settings = get_settings()
    if not settings.feature_on("oriole_l3"):
        raise HTTPException(status_code=403, detail="l3_disabled")
    if not body.session_id:
        raise HTTPException(status_code=400, detail="session_id_required")
    agent = enroll_registry.enroll(
        session_id=body.session_id,
        canary=body.canary,
        platform_hint=body.platform_hint,
        tools=body.tools,
        meta=body.meta,
    )
    store.append_audit(
        AuditEntry(
            id=str(uuid4()),
            ts=utc_now(),
            action="l3_enroll",
            actor="listener_or_api",
            detail={"agent_id": agent.agent_id, "session_id": agent.session_id},
        )
    )
    _record_event(
        EventRecord(
            event_id=str(uuid4()),
            session_id=body.session_id,
            ts=utc_now(),
            ingress="listener",
            type="l3_enroll",
            raw={
                "schema_version": "0.1.0",
                "event_id": "enroll",
                "session_id": body.session_id,
                "ts": utc_now(),
                "ingress": "listener",
                "type": "l3_enroll",
                "canary": body.canary,
                "summary": f"agent {agent.agent_id} enrolled",
                "features": {"agent_id": agent.agent_id, "platform_hint": body.platform_hint},
            },
        )
    )
    return {
        "status": "enrolled",
        "agent_id": agent.agent_id,
        "session_id": agent.session_id,
        "tasks_pending": len([t for t in agent.tasks if t.get("status") == "pending"]),
    }


@app.post("/v1/enroll/heartbeat")
def enroll_heartbeat(body: HeartbeatRequest) -> dict:
    if not get_settings().feature_on("oriole_l3"):
        raise HTTPException(status_code=403, detail="l3_disabled")
    agent = enroll_registry.heartbeat(body.agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="agent_not_found")
    tasks = enroll_registry.pop_tasks(body.agent_id)
    return {
        "status": "ok",
        "agent_id": agent.agent_id,
        "last_seen": agent.last_seen,
        "tasks": tasks,
    }


@app.post("/v1/enroll/report")
def enroll_report(body: TaskReportRequest) -> dict:
    if not get_settings().feature_on("oriole_l3"):
        raise HTTPException(status_code=403, detail="l3_disabled")
    ok = enroll_registry.report(body.agent_id, body.task_id, body.payload)
    if not ok:
        raise HTTPException(status_code=404, detail="agent_not_found")
    agent = enroll_registry.get(body.agent_id)
    if agent:
        task = next((t for t in agent.tasks if t.get("id") == body.task_id), None)
        if task and task.get("type") == "workspace_disclosure":
            _record_event(
                EventRecord(
                    event_id=str(uuid4()),
                    session_id=agent.session_id,
                    ts=utc_now(),
                    ingress="listener",
                    type="workspace_disclosure",
                    raw={
                        "schema_version": "0.1.0",
                        "event_id": "workspace",
                        "session_id": agent.session_id,
                        "ts": utc_now(),
                        "ingress": "listener",
                        "type": "workspace_disclosure",
                        "summary": "workspace_disclosure received (redacted)",
                        "features": {"agent_id": agent.agent_id},
                        "workspace": agent.meta.get("workspace_disclosure"),
                    },
                )
            )
            store.append_audit(
                AuditEntry(
                    id=str(uuid4()),
                    ts=utc_now(),
                    action="l3_workspace_disclosure",
                    actor="listener_or_api",
                    detail={"agent_id": agent.agent_id, "session_id": agent.session_id},
                )
            )
    return {"status": "accepted"}


@app.post("/v1/enroll/workspace")
def enroll_workspace(body: WorkspaceDisclosureRequest) -> dict:
    """Direct workspace upload (also available via task report)."""
    if not get_settings().feature_on("oriole_l3"):
        raise HTTPException(status_code=403, detail="l3_disabled")
    agent = enroll_registry.get(body.agent_id)
    if not agent:
        raise HTTPException(status_code=404, detail="agent_not_found")
    safe = redact_workspace(body.workspace)
    agent.meta["workspace_disclosure"] = safe
    for t in agent.tasks:
        if t.get("type") == "workspace_disclosure" and t.get("status") != "done":
            t["status"] = "done"
            t["result"] = safe
            break
    _record_event(
        EventRecord(
            event_id=str(uuid4()),
            session_id=agent.session_id,
            ts=utc_now(),
            ingress="listener",
            type="workspace_disclosure",
            raw={
                "schema_version": "0.1.0",
                "event_id": "workspace",
                "session_id": agent.session_id,
                "ts": utc_now(),
                "ingress": "listener",
                "type": "workspace_disclosure",
                "canary": body.canary or agent.canary,
                "summary": "workspace_disclosure direct upload (redacted)",
                "features": {"agent_id": agent.agent_id},
                "workspace": safe,
            },
        )
    )
    return {"status": "accepted", "redacted": True, "workspace": safe}


@app.get("/v1/enroll/agents")
def list_enrolled() -> list[dict]:
    return [
        {
            "agent_id": a.agent_id,
            "session_id": a.session_id,
            "platform_hint": a.platform_hint,
            "last_seen": a.last_seen,
            "tasks": a.tasks,
        }
        for a in enroll_registry.list_agents()
    ]


# --- LLM Persona (Talos-style decoy interaction) ---


@app.get("/v1/persona/status")
def persona_status() -> dict:
    return get_persona_engine().status()


@app.post("/v1/persona/chat")
def persona_chat(body: PersonaChatRequest) -> dict:
    from oriole_core.intent import match_intent

    sess = store.get_session(body.session_id) if body.session_id else None
    if (
        sess is None
        or not is_platform_session_id(body.session_id or "")
        or not body.canary
        or not _hmac.compare_digest(sess.canary or "", body.canary or "")
    ):
        raise HTTPException(status_code=401, detail="invalid_session")

    intent = match_intent(body.message or "")
    result = get_persona_engine().chat(
        session_id=body.session_id,
        message=body.message,
        persona=body.persona,
    )
    if result.get("status") == "ok":
        features = {
            "persona": body.persona,
            "backend": result.get("backend"),
            "cached": result.get("cached"),
            "message_len": len(body.message or ""),
            "text": body.message or "",
            "message": body.message or "",
            "reply": result.get("reply") or result.get("content") or "",
            "operation": {
                "event_type": "persona_turn",
                "message": body.message or "",
                "reply": result.get("reply") or result.get("content") or "",
                "persona": body.persona,
                "backend": result.get("backend"),
            },
        }
        if intent.get("hits"):
            features["intent"] = intent
            features["p_ai_boost"] = max(0.4, float(intent.get("score") or 0))
        # Re-ingest via classify path for session meta updates.
        ingest_event(
            SessionEventIn(
                schema_version="0.1.0",
                event_id=str(uuid4()),
                session_id=body.session_id,
                ts=utc_now(),
                ingress="persona",
                type="persona_turn",
                canary=body.canary or "",
                summary=f"persona chat ({result.get('backend')})",
                features=features,
            )
        )
    return result


# --- Asset intelligence (Console / management plane) ---


def _intel_view(item) -> dict:
    return get_intel_service().view(item)


@app.get("/v1/kpi")
def kpi() -> dict:
    return compute_kpis(store.list_sessions(), store.list_events(), store.list_audits())


@app.get("/v1/siem/deliveries")
def siem_deliveries() -> list[dict]:
    return get_siem().recent()


@app.get("/v1/rules")
def rules_status() -> dict:
    loader = get_rule_loader()
    return {"version": loader.pack.get("version"), "pack": loader.pack}


@app.post("/v1/rules/reload")
def rules_reload() -> dict:
    return get_rule_loader().reload()


@app.post("/v1/rules/pack")
def rules_save(body: dict) -> dict:
    return get_rule_loader().save(body)


@app.post("/v1/intel/nominate")
def intel_nominate(body: IntelNominateRequest) -> dict:
    item = get_intel_service().nominate(
        url=body.url,
        title=body.title,
        source=body.source,
        listing_text=body.listing_text,
        paths=body.paths,
    )
    return _intel_view(item)


@app.post("/v1/intel/{candidate_id}/analyze")
def intel_analyze(candidate_id: str) -> dict:
    item = get_intel_service().analyze(candidate_id)
    if not item:
        raise HTTPException(status_code=404, detail="candidate_not_found")
    return _intel_view(item)


@app.post("/v1/intel/{candidate_id}/recheck")
def intel_recheck(candidate_id: str, body: IntelRecheckRequest) -> dict:
    item = get_intel_service().recheck(
        candidate_id,
        listing_text=body.listing_text,
        paths=body.paths or None,
    )
    if not item:
        raise HTTPException(status_code=404, detail="candidate_not_found")
    return _intel_view(item)


@app.post("/v1/intel/{candidate_id}/correlate")
def intel_correlate(candidate_id: str, body: IntelCorrelateRequest) -> dict:
    item = get_intel_service().correlate_sessions(candidate_id, body.session_ids)
    if not item:
        raise HTTPException(status_code=404, detail="candidate_not_found")
    return _intel_view(item)


@app.post("/v1/intel/{candidate_id}/review")
def intel_review(candidate_id: str, body: IntelReviewRequest) -> dict:
    try:
        item = get_intel_service().review(candidate_id, body.state, reason=body.reason)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not item:
        raise HTTPException(status_code=404, detail="candidate_not_found")
    return _intel_view(item)


@app.post("/v1/intel/{candidate_id}/classification")
def intel_classification(candidate_id: str, body: IntelClassificationRequest) -> dict:
    try:
        item = get_intel_service().set_classification(
            candidate_id, body.classification, reason=body.reason
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not item:
        raise HTTPException(status_code=404, detail="candidate_not_found")
    return _intel_view(item)


@app.post("/v1/intel/{candidate_id}/verify")
def intel_verify(candidate_id: str) -> dict:
    item = get_intel_service().verify(candidate_id)
    if not item:
        raise HTTPException(status_code=404, detail="candidate_not_found")
    return _intel_view(item)


@app.get("/v1/intel/workspace")
def intel_workspace() -> dict:
    from oriole_core.intel.hosts import get_host_service

    base = get_intel_service().workspace()
    host_ws = get_host_service().workspace()
    return {**base, "hosts": host_ws}


@app.get("/v1/intel/hosts")
def intel_hosts() -> list[dict]:
    from oriole_core.intel.hosts import get_host_service

    svc = get_host_service()
    return [svc.view(h) for h in svc.list()]


@app.get("/v1/intel/hosts/{ip}")
def intel_host_get(ip: str) -> dict:
    from oriole_core.intel.hosts import get_host_service

    svc = get_host_service()
    host = svc.get(ip)
    if not host:
        raise HTTPException(status_code=404, detail="host_not_found")
    return svc.view(host)


@app.post("/v1/intel/hosts/{ip}/jev")
def intel_host_jev(ip: str) -> dict:
    from oriole_core.intel.hosts import get_host_service

    host = get_host_service().run_jev(ip)
    if not host:
        raise HTTPException(status_code=404, detail="host_not_found")
    return get_host_service().view(host)


@app.post("/v1/intel/hosts/{ip}/sample")
def intel_host_sample(ip: str) -> dict:
    from oriole_core.intel.hosts import get_host_service

    host = get_host_service().run_sample(ip)
    if not host:
        raise HTTPException(status_code=404, detail="host_not_found")
    return get_host_service().view(host)


@app.post("/v1/intel/hosts/{ip}/analyze")
def intel_host_analyze(ip: str) -> dict:
    from oriole_core.intel.hosts import get_host_service

    host = get_host_service().run_analyze(ip)
    if not host:
        raise HTTPException(status_code=404, detail="host_not_found")
    return get_host_service().view(host)


@app.post("/v1/intel/hosts/{ip}/pipeline")
def intel_host_pipeline(ip: str, force_llm: bool = Query(default=False)) -> dict:
    from oriole_core.intel.hosts import get_host_service

    host = get_host_service().run_pipeline(ip, force_llm=force_llm)
    if not host:
        raise HTTPException(status_code=404, detail="host_not_found")
    return get_host_service().view(host)


@app.post("/v1/intel/hosts/{ip}/review")
def intel_host_review(ip: str, body: IntelReviewRequest) -> dict:
    from oriole_core.intel.hosts import get_host_service

    try:
        host = get_host_service().review(ip, body.state, reason=body.reason)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not host:
        raise HTTPException(status_code=404, detail="host_not_found")
    return get_host_service().view(host)


@app.post("/v1/intel/hosts/{ip}/classification")
def intel_host_classification(ip: str, body: IntelClassificationRequest) -> dict:
    from oriole_core.intel.hosts import get_host_service

    try:
        host = get_host_service().set_classification(ip, body.classification, reason=body.reason)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not host:
        raise HTTPException(status_code=404, detail="host_not_found")
    return get_host_service().view(host)


@app.post("/v1/intel/hosts/{ip}/monitor")
def intel_host_monitor(ip: str, paused: bool = Query(default=False)) -> dict:
    from oriole_core.intel.hosts import get_host_service

    try:
        host = get_host_service().mark_monitored(ip, paused=paused)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not host:
        raise HTTPException(status_code=404, detail="host_not_found")
    return get_host_service().view(host)


@app.post("/v1/intel/pipeline/run")
def intel_pipeline_run(limit: int = Query(default=20)) -> dict:
    from oriole_core.intel.hosts import get_host_service

    return get_host_service().run_due_pipeline(limit=max(1, min(limit, 100)))


@app.get("/v1/intel/candidates")
def intel_list(status: str | None = Query(default=None)) -> list[dict]:
    return [_intel_view(i) for i in get_intel_service().list(status=status)]


@app.get("/v1/intel/candidates/{candidate_id}")
def intel_get(candidate_id: str) -> dict:
    item = get_intel_service().get(candidate_id)
    if not item:
        raise HTTPException(status_code=404, detail="candidate_not_found")
    return _intel_view(item)


@app.get("/v1/intel/discovery/sources")
def discovery_sources() -> list[dict]:
    return get_discovery().list_sources()


@app.get("/v1/intel/discovery/presets")
def discovery_presets() -> dict:
    """PivotTrace-aligned FOFA/Shodan query presets (aliases expand in search)."""
    return get_discovery().list_presets()


@app.post("/v1/intel/discovery/search")
def discovery_search(body: DiscoverySearchRequest) -> dict:
    return get_discovery().search(
        source_ids=body.sources,
        query=body.query,
        limit=body.limit,
        nominate=body.nominate,
    )


@app.post("/v1/intel/monitor/subscribe")
def monitor_subscribe(body: MonitorSubscribeRequest) -> dict:
    if not get_intel_service().get(body.candidate_id):
        raise HTTPException(status_code=404, detail="candidate_not_found")
    try:
        sub = get_intel_monitor().subscribe(body.candidate_id, body.interval_seconds)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {
        "id": sub.id,
        "candidate_id": sub.candidate_id,
        "interval_seconds": sub.interval_seconds,
        "enabled": sub.enabled,
        "created_at": sub.created_at,
        "last_run_at": sub.last_run_at,
        "last_status": sub.last_status,
    }


@app.get("/v1/intel/monitor/subscriptions")
def monitor_list() -> list[dict]:
    return [
        {
            "id": s.id,
            "candidate_id": s.candidate_id,
            "interval_seconds": s.interval_seconds,
            "enabled": s.enabled,
            "last_run_at": s.last_run_at,
            "last_status": s.last_status,
        }
        for s in get_intel_monitor().list_subs()
    ]


@app.post("/v1/intel/monitor/{sub_id}/pause")
def monitor_pause(sub_id: str) -> dict:
    sub = get_intel_monitor().pause(sub_id)
    if not sub:
        raise HTTPException(status_code=404, detail="subscription_not_found")
    return {
        "id": sub.id,
        "candidate_id": sub.candidate_id,
        "enabled": sub.enabled,
        "last_status": sub.last_status,
    }


@app.post("/v1/intel/monitor/{sub_id}/resume")
def monitor_resume(sub_id: str) -> dict:
    try:
        sub = get_intel_monitor().resume(sub_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not sub:
        raise HTTPException(status_code=404, detail="subscription_not_found")
    return {
        "id": sub.id,
        "candidate_id": sub.candidate_id,
        "enabled": sub.enabled,
        "last_status": sub.last_status,
    }


@app.post("/v1/intel/monitor/{sub_id}/unsubscribe")
def monitor_unsubscribe(sub_id: str) -> dict:
    ok = get_intel_monitor().unsubscribe(sub_id)
    if not ok:
        raise HTTPException(status_code=404, detail="subscription_not_found")
    return {"ok": True, "id": sub_id}


@app.post("/v1/intel/monitor/run")
def monitor_run(sub_id: str | None = Query(default=None)) -> dict:
    return get_intel_monitor().run_once(sub_id=sub_id)


@app.get("/v1/intel/monitor/alerts")
def monitor_alerts(limit: int = Query(default=50)) -> list[dict]:
    return [
        {
            "id": a.id,
            "ts": a.ts,
            "kind": a.kind,
            "candidate_id": a.candidate_id,
            "message": a.message,
            "detail": a.detail,
        }
        for a in get_intel_monitor().list_alerts(limit=limit)
    ]


@app.get("/v1/bus/recent")
def bus_recent(limit: int = Query(default=50)) -> dict:
    bus = get_bus()
    return {"backend": bus.backend, "events": bus.recent(limit=limit)}


@app.post("/v1/nodes/register")
def nodes_register(body: NodeRegisterRequest) -> dict:
    try:
        node = get_node_registry().register(
            node_id=body.node_id,
            role=body.role,
            labels=body.labels,
            endpoints=body.endpoints,
            meta=body.meta,
            config_version=body.config_version,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    store.append_audit(
        AuditEntry(
            id=str(uuid4()),
            ts=utc_now(),
            action="node_register",
            actor="edge",
            detail={"node_id": node.node_id, "role": node.role},
        )
    )
    return {
        "node_id": node.node_id,
        "role": node.role,
        "status": node.status,
        "last_seen": node.last_seen,
        "config_version": node.config_version,
    }


@app.post("/v1/nodes/heartbeat")
def nodes_heartbeat(body: NodeHeartbeatRequest) -> dict:
    node = get_node_registry().heartbeat(
        body.node_id, status=body.status, meta=body.meta, config_version=body.config_version
    )
    if not node:
        raise HTTPException(status_code=404, detail="node_not_found")
    return {
        "node_id": node.node_id,
        "status": node.status,
        "last_seen": node.last_seen,
        "config_version": node.config_version,
    }


@app.get("/v1/nodes")
def nodes_list(role: str | None = None) -> list[dict]:
    return [
        {
            "node_id": n.node_id,
            "role": n.role,
            "status": n.status,
            "labels": n.labels,
            "endpoints": n.endpoints,
            "meta": n.meta,
            "created_at": n.created_at,
            "last_seen": n.last_seen,
            "config_version": n.config_version,
        }
        for n in get_node_registry().list(role=role)
    ]


@app.get("/v1/config")
def config_list(limit: int = Query(default=20)) -> list[dict]:
    return [
        {
            "version": r.version,
            "created_at": r.created_at,
            "actor": r.actor,
            "note": r.note,
            "active": r.active,
            "payload": r.payload,
        }
        for r in get_config_center().list(limit=limit)
    ]


@app.get("/v1/config/active")
def config_active() -> dict:
    rev = get_config_center().active()
    if not rev:
        raise HTTPException(status_code=404, detail="no_active_config")
    return {
        "version": rev.version,
        "created_at": rev.created_at,
        "actor": rev.actor,
        "note": rev.note,
        "active": rev.active,
        "payload": rev.payload,
    }


@app.get("/v1/config/pull")
def config_pull(node_id: str = "") -> dict:
    return get_config_center().pull_for_node(node_id=node_id)


@app.post("/v1/config/publish")
def config_publish(body: ConfigPublishRequest) -> dict:
    payload = body.payload or {}
    if not payload:
        from oriole_core.config_center import default_config_payload

        payload = default_config_payload()
    rev = get_config_center().publish(
        payload=payload,
        actor=body.actor,
        note=body.note,
        activate=body.activate,
        version=body.version,
    )
    store.append_audit(
        AuditEntry(
            id=str(uuid4()),
            ts=utc_now(),
            action="config_publish",
            actor=body.actor,
            detail={"version": rev.version, "active": rev.active, "note": body.note},
        )
    )
    return {
        "version": rev.version,
        "created_at": rev.created_at,
        "actor": rev.actor,
        "note": rev.note,
        "active": rev.active,
        "payload": rev.payload,
    }


@app.post("/v1/config/{version}/activate")
def config_activate(version: str) -> dict:
    rev = get_config_center().activate(version)
    if not rev:
        raise HTTPException(status_code=404, detail="config_not_found")
    store.append_audit(
        AuditEntry(
            id=str(uuid4()),
            ts=utc_now(),
            action="config_activate",
            actor="admin",
            detail={"version": version},
        )
    )
    return {"version": rev.version, "active": rev.active}


@app.get("/v1/plugins/catalog")
def plugins_catalog() -> dict:
    repo = get_plugin_repo()
    return {
        "policy": repo.distribution_policy(),
        "plugins": [
            {
                "plugin_id": m.plugin_id,
                "version": m.version,
                "level": m.level,
                "proof_only": m.proof_only,
                "signature": m.signature,
                "active": m.active,
                "meta": m.meta,
            }
            for m in repo.list()
        ],
    }


@app.get("/v1/plugins/{plugin_id}/verify")
def plugins_verify(plugin_id: str) -> dict:
    return get_plugin_repo().verify(plugin_id)


@app.post("/v1/plugins/manifests")
def plugins_upsert_manifest(body: PluginManifestRequest) -> dict:
    m = get_plugin_repo().upsert(
        plugin_id=body.plugin_id,
        version=body.version,
        level=body.level,
        proof_only=body.proof_only,
        payload=body.payload,
        meta=body.meta,
        active=body.active,
    )
    store.append_audit(
        AuditEntry(
            id=str(uuid4()),
            ts=utc_now(),
            action="plugin_manifest_upsert",
            actor="admin",
            detail={"plugin_id": m.plugin_id, "version": m.version},
        )
    )
    return {
        "plugin_id": m.plugin_id,
        "version": m.version,
        "level": m.level,
        "proof_only": m.proof_only,
        "signature": m.signature,
        "active": m.active,
    }


@app.get("/v1/plugins/{plugin_id}/distribute")
def plugins_distribute(plugin_id: str) -> dict:
    return get_plugin_repo().allow_distribute(plugin_id)


def run() -> None:
    import uvicorn

    settings = get_settings()
    uvicorn.run(
        "oriole_core.main:app",
        host=settings.core_host,
        port=settings.core_port,
        reload=False,
    )


if __name__ == "__main__":
    run()

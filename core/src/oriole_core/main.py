from datetime import datetime, timezone
from uuid import uuid4

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.base import BaseHTTPMiddleware

from oriole_core import __version__
from oriole_core.auth import extract_bearer, get_auth
from oriole_core.canary import mint_canary, new_session_id
from oriole_core.counter import get_counter_host
from oriole_core.counter.approval import approval_registry
from oriole_core.counter.tasks import task_registry
from oriole_core.decide import decide
from oriole_core.enroll import enroll_registry
from oriole_core.evidence import build_report, render_markdown, seal_report, verify_seal
from oriole_core.fingerprint import match_fingerprint, merge_fingerprint
from oriole_core.intel import get_intel_service
from oriole_core.models import (
    ApprovalDecideRequest,
    ApprovalRequest,
    AuditRecord,
    CallbackRequest,
    CounterRunRequest,
    CreateSessionRequest,
    CreateSessionResponse,
    DiscoverySearchRequest,
    EnrollRequest,
    HeartbeatRequest,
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
from oriole_core.objects import store_payload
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
    from oriole_core.intel.monitor import reset_intel_monitor
    from oriole_core.intel.service import reset_intel_service
    from oriole_core.cred_reuse import reset_cred_reuse, get_cred_reuse
    from oriole_core.nodes import reset_node_registry, get_node_registry
    from oriole_core.plugins_repo import reset_plugin_repo, get_plugin_repo

    store.use(build_store())
    reset_intel_service()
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
    yield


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
        "ts": datetime.now(timezone.utc).isoformat(),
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


@app.post("/v1/sessions", response_model=CreateSessionResponse)
def create_session(body: CreateSessionRequest) -> CreateSessionResponse:
    settings = get_settings()
    session_id = new_session_id()
    tokens = mint_canary(settings.oriole_canary_secret, session_id, body.ingress)
    store.put_session(
        SessionRecord(
            session_id=tokens.session_id,
            canary=tokens.canary,
            nonce=tokens.nonce,
            ingress=body.ingress,
            created_at=utc_now(),
            meta={**body.meta, "classification": {"role": "unknown", "p_ai": 0.0, "reasons": []}},
        )
    )
    return CreateSessionResponse(
        session_id=tokens.session_id,
        canary=tokens.canary,
        nonce=tokens.nonce,
        ingress=body.ingress,
    )


@app.get("/v1/sessions", response_model=list[SessionView])
def list_sessions() -> list[SessionView]:
    out: list[SessionView] = []
    for sess in store.list_sessions():
        classification = (sess.meta or {}).get("classification") or {}
        out.append(
            SessionView(
                session_id=sess.session_id,
                ingress=sess.ingress,
                created_at=sess.created_at,
                canary=sess.canary,
                nonce=sess.nonce,
                classification=classification,
                meta={k: v for k, v in (sess.meta or {}).items() if k != "classification"},
            )
        )
    return out


@app.get("/v1/sessions/{session_id}", response_model=SessionView)
def get_session(session_id: str) -> SessionView:
    sess = store.get_session(session_id)
    if sess is None:
        raise HTTPException(status_code=404, detail="session_not_found")
    classification = (sess.meta or {}).get("classification") or {}
    return SessionView(
        session_id=sess.session_id,
        ingress=sess.ingress,
        created_at=sess.created_at,
        canary=sess.canary,
        nonce=sess.nonce,
        classification=classification,
        meta={k: v for k, v in (sess.meta or {}).items() if k != "classification"},
    )


@app.post("/v1/events")
def ingest_event(body: SessionEventIn) -> dict:
    if body.schema_version != "0.1.0":
        raise HTTPException(status_code=400, detail="unsupported schema_version")

    features = dict(body.features or {})
    ua = ""
    if body.actor_hints and body.actor_hints.get("ua"):
        ua = str(body.actor_hints.get("ua"))
        features.setdefault("ua", ua)
    elif features.get("ua"):
        ua = str(features.get("ua"))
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
    classification = classify_event(body.type, features, recent_events=recent)
    fp = match_fingerprint(ua=ua, features=features, event_type=body.type)
    digest, ref = store_payload(body.model_dump())

    session = store.get_session(body.session_id)
    if session is None:
        sprt = sprt_observe(None, body.type, features)
        decision = decide(classification, sprt, fp)
        meta = {
            "classification": classification,
            "sprt": sprt,
            "decide": decision,
            "fingerprint": fp,
        }
        if cred_attr:
            meta["credential_reuse"] = cred_attr
        store.put_session(
            SessionRecord(
                session_id=body.session_id,
                canary=body.canary or "",
                nonce="",
                ingress=body.ingress,
                created_at=utc_now(),
                meta=meta,
            )
        )
    else:
        merged = merge_classification((session.meta or {}).get("classification"), classification)
        sprt = sprt_observe((session.meta or {}).get("sprt"), body.type, features)
        fp = merge_fingerprint((session.meta or {}).get("fingerprint"), fp)
        decision = decide(merged, sprt, fp)
        patch = {
            "classification": merged,
            "sprt": sprt,
            "decide": decision,
            "fingerprint": fp,
        }
        if cred_attr:
            patch["credential_reuse"] = cred_attr
        store.update_session_meta(body.session_id, patch)
        classification = merged

    sess_now = store.get_session(body.session_id)
    sess_meta = (sess_now.meta if sess_now else {}) or {}
    raw = body.model_dump()
    raw["payload_sha256"] = digest
    raw["payload_ref"] = ref
    raw["classification"] = classification
    raw["sprt"] = sess_meta.get("sprt")
    raw["decide"] = sess_meta.get("decide")
    raw["fingerprint"] = sess_meta.get("fingerprint")
    if cred_attr:
        raw["credential_reuse"] = cred_attr

    _record_event(
        EventRecord(
            event_id=body.event_id or str(uuid4()),
            session_id=body.session_id,
            ts=body.ts or utc_now(),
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
    }


@app.get("/v1/sessions/{session_id}/timeline", response_model=list[TimelineItem])
def session_timeline(session_id: str) -> list[TimelineItem]:
    events = store.list_events(session_id)
    if not events and store.get_session(session_id) is None:
        raise HTTPException(status_code=404, detail="session_not_found")
    return [
        TimelineItem(
            event_id=e.event_id,
            session_id=e.session_id,
            ts=e.ts,
            ingress=e.ingress,
            type=e.type,
            summary=(e.raw or {}).get("summary"),
        )
        for e in events
    ]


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


@app.get("/v1/events")
def list_events(session_id: str | None = Query(default=None)) -> list[dict]:
    return [e.raw for e in store.list_events(session_id)]


@app.get("/v1/counter/plugins")
def counter_plugins() -> dict:
    host = get_counter_host()
    return {"plugins": host.list_plugins(), "l4": get_settings().feature_on("oriole_l4")}


@app.post("/v1/counter/run/{plugin_id}")
def counter_run(plugin_id: str, body: CounterRunRequest = CounterRunRequest()) -> dict:
    ctx = {
        "source": "api",
        "session_id": body.session_id,
        "canary": body.canary,
        "require_approval": body.require_approval,
        "auto_approved": body.auto_approved,
        "listener_base": body.listener_base,
        "web_base": body.web_base,
        "ttl_seconds": body.ttl_seconds,
        "max_callbacks": body.max_callbacks,
        **body.meta,
    }
    if body.session_id:
        sess = store.get_session(body.session_id)
        if sess and not body.canary:
            ctx["canary"] = sess.canary
    result = get_counter_host().run(plugin_id, ctx)
    store.append_audit(
        AuditEntry(
            id=str(uuid4()),
            ts=utc_now(),
            action="counter_run",
            actor="api",
            detail={
                "plugin_id": plugin_id,
                "session_id": body.session_id,
                "result_status": result.get("status"),
                "task_id": result.get("task_id"),
            },
        )
    )
    if result.get("status") == "armed" and body.session_id:
        _record_event(
            EventRecord(
                event_id=str(uuid4()),
                session_id=body.session_id,
                ts=utc_now(),
                ingress="counter",
                type="l4_armed",
                raw={
                    "schema_version": "0.1.0",
                    "event_id": "l4-armed",
                    "session_id": body.session_id,
                    "ts": utc_now(),
                    "ingress": "counter",
                    "type": "l4_armed",
                    "summary": f"L4 path {plugin_id} armed",
                    "features": {
                        "path": plugin_id,
                        "task_id": result.get("task_id"),
                    },
                },
            )
        )
    return result


@app.post("/v1/counter/approvals")
def request_approval(body: ApprovalRequest) -> dict:
    rec = approval_registry.request(body.session_id, body.path_id, reason=body.reason)
    store.append_audit(
        AuditEntry(
            id=str(uuid4()),
            ts=utc_now(),
            action="l4_approval_request",
            actor="api",
            detail={"approval_id": rec.id, "session_id": rec.session_id, "path_id": rec.path_id},
        )
    )
    return {
        "id": rec.id,
        "session_id": rec.session_id,
        "path_id": rec.path_id,
        "status": rec.status,
        "reason": rec.reason,
        "created_at": rec.created_at,
    }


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
            detail={"approval_id": rec.id, "status": rec.status, "path_id": rec.path_id},
        )
    )
    return {
        "id": rec.id,
        "session_id": rec.session_id,
        "path_id": rec.path_id,
        "status": rec.status,
        "actor": rec.actor,
        "decided_at": rec.decided_at,
    }


@app.get("/v1/counter/approvals")
def list_approvals(status: str | None = Query(default=None)) -> list[dict]:
    return [
        {
            "id": r.id,
            "session_id": r.session_id,
            "path_id": r.path_id,
            "status": r.status,
            "actor": r.actor,
            "reason": r.reason,
            "created_at": r.created_at,
            "decided_at": r.decided_at,
        }
        for r in approval_registry.list(status=status)
    ]


@app.post("/v1/counter/callback")
def counter_callback(body: CallbackRequest) -> dict:
    """L4 proof callback — bound to armed task + session canary."""
    code, task = task_registry.callback(
        body.task_id, body.session_id, body.canary, body.fingerprint
    )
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
                "summary": f"L4 callback success path={task.path_id}",
                "features": {
                    "path": task.path_id,
                    "task_id": task.task_id,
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
            },
        )
    )
    return {"status": "l4_success", "task_id": task.task_id, "path_id": task.path_id}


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
        }
        for t in task_registry.list(session_id=session_id)
    ]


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
    result = get_persona_engine().chat(
        session_id=body.session_id,
        message=body.message,
        persona=body.persona,
    )
    if result.get("status") == "ok":
        _record_event(
            EventRecord(
                event_id=str(uuid4()),
                session_id=body.session_id,
                ts=utc_now(),
                ingress="persona",
                type="persona_turn",
                raw={
                    "schema_version": "0.1.0",
                    "event_id": "persona",
                    "session_id": body.session_id,
                    "ts": utc_now(),
                    "ingress": "persona",
                    "type": "persona_turn",
                    "canary": body.canary,
                    "summary": f"persona chat ({result.get('backend')})",
                    "features": {
                        "persona": body.persona,
                        "backend": result.get("backend"),
                        "cached": result.get("cached"),
                        "message_len": len(body.message or ""),
                    },
                },
            )
        )
    return result


# --- Asset intelligence (Console / management plane) ---


def _intel_view(item) -> dict:
    return {
        "id": item.id,
        "url": item.url,
        "title": item.title,
        "source": item.source,
        "status": item.status,
        "paths": item.paths,
        "fingerprint": item.fingerprint,
        "llm_analysis": item.llm_analysis,
        "review_state": item.review_state,
        "linked_sessions": getattr(item, "linked_sessions", []) or [],
        "last_recheck_at": getattr(item, "last_recheck_at", "") or "",
        "created_at": item.created_at,
        "updated_at": item.updated_at,
    }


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
        item = get_intel_service().review(candidate_id, body.state)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not item:
        raise HTTPException(status_code=404, detail="candidate_not_found")
    return _intel_view(item)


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
    sub = get_intel_monitor().subscribe(body.candidate_id, body.interval_seconds)
    return {
        "id": sub.id,
        "candidate_id": sub.candidate_id,
        "interval_seconds": sub.interval_seconds,
        "enabled": sub.enabled,
        "created_at": sub.created_at,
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

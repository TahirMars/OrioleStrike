from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class CreateSessionRequest(BaseModel):
    ingress: str = "web"
    actor_ip: str = ""
    meta: dict[str, Any] = Field(default_factory=dict)


class CreateSessionResponse(BaseModel):
    schema_version: str = "0.1.0"
    session_id: str
    canary: str
    nonce: str
    ingress: str


class SessionEventIn(BaseModel):
    schema_version: str = "0.1.0"
    event_id: str
    session_id: str
    ts: str
    ingress: str
    type: str
    actor_hints: dict[str, Any] | None = None
    canary: str | None = None
    payload_ref: str | None = None
    payload_sha256: str | None = None
    features: dict[str, Any] | None = None
    summary: str | None = None


class TimelineItem(BaseModel):
    event_id: str
    session_id: str
    ts: str
    ingress: str
    type: str
    summary: str | None = None
    actor_ip: str | None = None
    payload_ref: str | None = None
    payload_sha256: str | None = None
    operation: dict[str, Any] = Field(default_factory=dict)
    operation_packet: dict[str, Any] = Field(default_factory=dict)
    has_payload: bool = False


class SessionView(BaseModel):
    session_id: str
    ingress: str
    created_at: str
    canary: str
    nonce: str
    classification: dict[str, Any] = Field(default_factory=dict)
    meta: dict[str, Any] = Field(default_factory=dict)


class AuditRecord(BaseModel):
    id: str
    ts: str
    action: str
    actor: str
    detail: dict[str, Any] = Field(default_factory=dict)


class EnrollRequest(BaseModel):
    session_id: str
    canary: str = ""
    platform_hint: str = ""
    tools: list[str] = Field(default_factory=list)
    meta: dict[str, Any] = Field(default_factory=dict)


class HeartbeatRequest(BaseModel):
    agent_id: str


class TaskReportRequest(BaseModel):
    agent_id: str
    task_id: str
    payload: dict[str, Any] = Field(default_factory=dict)


class IntelNominateRequest(BaseModel):
    url: str
    title: str = ""
    source: str = "manual"
    listing_text: str = ""
    paths: list[str] = Field(default_factory=list)


class IntelReviewRequest(BaseModel):
    state: str
    reason: str = ""


class IntelClassificationRequest(BaseModel):
    classification: str
    reason: str = ""


class IntelRecheckRequest(BaseModel):
    listing_text: str = ""
    paths: list[str] = Field(default_factory=list)


class IntelCorrelateRequest(BaseModel):
    session_ids: list[str] = Field(default_factory=list)


class DiscoverySearchRequest(BaseModel):
    query: str = "directory listing"
    sources: list[str] = Field(default_factory=lambda: ["demo"])
    limit: int = 10
    nominate: bool = True


class MonitorSubscribeRequest(BaseModel):
    candidate_id: str
    interval_seconds: int | None = None


class LoginRequest(BaseModel):
    username: str
    password: str


class WorkspaceDisclosureRequest(BaseModel):
    agent_id: str
    session_id: str = ""
    canary: str = ""
    workspace: dict[str, Any] = Field(default_factory=dict)


class CounterRunRequest(BaseModel):
    session_id: str = ""
    actor_ip: str = ""
    canary: str = ""
    require_approval: bool = True
    auto_approved: bool = False
    listener_base: str = "http://127.0.0.1:8083"
    web_base: str = "http://127.0.0.1:8081"
    ttl_seconds: int = 600
    max_callbacks: int = 5
    meta: dict[str, Any] = Field(default_factory=dict)


class SessionDeleteRequest(BaseModel):
    """Body delete avoids path-param breakage when session_id contains '/' or XSS probes."""

    session_id: str = ""
    session_ids: list[str] = Field(default_factory=list)
    actor_ip: str = ""


class ApprovalRequest(BaseModel):
    session_id: str = ""
    actor_ip: str = ""
    path_id: str = "all"
    reason: str = ""


class CounterEnsureRequest(BaseModel):
    """Edge helper: if this actor IP is already approved, arm the current session."""

    session_id: str
    canary: str = ""
    actor_ip: str = ""
    path_id: str = "all"
    listener_base: str = ""
    web_base: str = ""


class ApprovalDecideRequest(BaseModel):
    status: str  # approved|denied
    actor: str = "console"


class CallbackRequest(BaseModel):
    session_id: str
    canary: str = ""
    task_id: str
    fingerprint: dict[str, Any] = Field(default_factory=dict)
    platform_access: Any = None
    db_access: Any = None
    access: dict[str, Any] = Field(default_factory=dict)


class PersonaChatRequest(BaseModel):
    session_id: str
    message: str
    canary: str = ""
    persona: str = "linux_shell"


class NodeRegisterRequest(BaseModel):
    node_id: str
    role: str = "other"
    labels: dict[str, Any] = Field(default_factory=dict)
    endpoints: dict[str, Any] = Field(default_factory=dict)
    meta: dict[str, Any] = Field(default_factory=dict)
    config_version: str = ""


class NodeHeartbeatRequest(BaseModel):
    node_id: str
    status: str = "online"
    meta: dict[str, Any] = Field(default_factory=dict)
    config_version: str = ""


class ConfigPublishRequest(BaseModel):
    payload: dict[str, Any] = Field(default_factory=dict)
    note: str = ""
    actor: str = "admin"
    activate: bool = True
    version: str | None = None


class PluginManifestRequest(BaseModel):
    plugin_id: str
    version: str = "1"
    level: int = 4
    proof_only: bool = True
    payload: dict[str, Any] = Field(default_factory=dict)
    meta: dict[str, Any] = Field(default_factory=dict)
    active: bool = True

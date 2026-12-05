"""Data models for E05 web application and API inventory and bounded replay."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class ProtocolType(str, Enum):
    HTTP = "http"
    HTTPS = "https"
    GRAPHQL = "graphql"
    WEBSOCKET = "websocket"


class AuthScheme(str, Enum):
    NONE = "none"
    BEARER_JWT = "bearer_jwt"
    API_KEY = "api_key"
    COOKIE_SESSION = "cookie_session"
    BASIC = "basic"
    OAUTH2 = "oauth2"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class CredentialRef:
    """Opaque reference to a captured or configured credential without raw secret material."""

    ref_id: str
    scheme: AuthScheme
    location: str  # header, cookie, query
    field_name: str
    redacted_preview: str = "[REDACTED]"

    def to_dict(self) -> dict[str, Any]:
        return {
            "ref_id": self.ref_id,
            "scheme": self.scheme.value,
            "location": self.location,
            "field_name": self.field_name,
            "redacted_preview": self.redacted_preview,
        }


@dataclass(frozen=True)
class RoleSession:
    """Isolated role/identity session model."""

    role_id: str
    identity_name: str
    credential_refs: tuple[CredentialRef, ...] = ()
    allowed_hosts: tuple[str, ...] = ()
    session_isolated: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "role_id": self.role_id,
            "identity_name": self.identity_name,
            "credential_refs": [c.to_dict() for c in self.credential_refs],
            "allowed_hosts": list(self.allowed_hosts),
            "session_isolated": self.session_isolated,
        }


@dataclass(frozen=True)
class UnsupportedProtocolFeature:
    """Explicit record of an unsupported protocol feature or malformed description."""

    feature: str
    protocol: str
    endpoint_id: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class WebEndpoint:
    """Normalized web/API endpoint modeled from traffic or API descriptions."""

    endpoint_id: str
    method: str
    url: str
    normalized_path: str
    protocol: ProtocolType
    auth_schemes: tuple[AuthScheme, ...] = (AuthScheme.NONE,)
    parameters: tuple[str, ...] = ()
    provenance_source: str = "unknown"
    provenance_ref: str = ""
    graphql_operations: tuple[str, ...] = ()
    malformed_warnings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "endpoint_id": self.endpoint_id,
            "method": self.method,
            "url": self.url,
            "normalized_path": self.normalized_path,
            "protocol": self.protocol.value,
            "auth_schemes": [s.value for s in self.auth_schemes],
            "parameters": list(self.parameters),
            "provenance_source": self.provenance_source,
            "provenance_ref": self.provenance_ref,
            "graphql_operations": list(self.graphql_operations),
            "malformed_warnings": list(self.malformed_warnings),
        }


@dataclass
class ApplicationInventory:
    """Consolidated web/API application inventory with redacted credential references."""

    inventory_id: str
    app_name: str
    base_urls: list[str] = field(default_factory=list)
    endpoints: list[WebEndpoint] = field(default_factory=list)
    roles: list[RoleSession] = field(default_factory=list)
    unsupported_features: list[UnsupportedProtocolFeature] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    redacted_credentials_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "inventory_id": self.inventory_id,
            "app_name": self.app_name,
            "base_urls": list(self.base_urls),
            "endpoints": [e.to_dict() for e in self.endpoints],
            "roles": [r.to_dict() for r in self.roles],
            "unsupported_features": [u.to_dict() for u in self.unsupported_features],
            "warnings": list(self.warnings),
            "redacted_credentials_count": self.redacted_credentials_count,
        }


@dataclass(frozen=True)
class ReplayBudget:
    """Deterministic execution limits for bounded replay."""

    max_requests: int = 50
    max_redirects: int = 3
    max_payload_bytes: int = 65536
    timeout_seconds: float = 5.0
    max_ws_frames: int = 10

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ReplayRequest:
    """Bounded replay request bound to an explicit role and endpoint."""

    request_id: str
    method: str
    url: str
    protocol: ProtocolType = ProtocolType.HTTPS
    role_id: str = "anonymous"
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""
    graphql_operation: str = ""
    ws_messages: tuple[str, ...] = ()
    provenance_ref: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "method": self.method,
            "url": self.url,
            "protocol": self.protocol.value,
            "role_id": self.role_id,
            "headers": dict(self.headers),
            "body": self.body,
            "graphql_operation": self.graphql_operation,
            "ws_messages": list(self.ws_messages),
            "provenance_ref": self.provenance_ref,
        }


@dataclass(frozen=True)
class ReplayResponse:
    """Observed response from bounded replay."""

    request_id: str
    status_code: int
    headers: dict[str, str] = field(default_factory=dict)
    body_excerpt: str = ""
    redirect_chain: tuple[str, ...] = ()
    latency_ms: float = 0.0
    protocol: ProtocolType = ProtocolType.HTTPS
    ws_responses: tuple[str, ...] = ()
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "status_code": self.status_code,
            "headers": dict(self.headers),
            "body_excerpt": self.body_excerpt,
            "redirect_chain": list(self.redirect_chain),
            "latency_ms": self.latency_ms,
            "protocol": self.protocol.value,
            "ws_responses": list(self.ws_responses),
            "error": self.error,
        }


@dataclass(frozen=True)
class BlockedReplayAttempt:
    """Record of a replay or redirect blocked by scope or identity policy."""

    request_id: str
    url: str
    role_id: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ReplayTranscript:
    """Complete provenance-bound transcript of a bounded replay session."""

    transcript_id: str
    inventory_id: str
    scope_ref: str
    budget: ReplayBudget
    status: str  # completed, budget_exhausted, scope_blocked, partial
    requests_executed: int = 0
    records: list[dict[str, Any]] = field(default_factory=list)
    blocked_attempts: list[BlockedReplayAttempt] = field(default_factory=list)
    unsupported_features: list[UnsupportedProtocolFeature] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "transcript_id": self.transcript_id,
            "inventory_id": self.inventory_id,
            "scope_ref": self.scope_ref,
            "budget": self.budget.to_dict(),
            "status": self.status,
            "requests_executed": self.requests_executed,
            "records": list(self.records),
            "blocked_attempts": [b.to_dict() for b in self.blocked_attempts],
            "unsupported_features": [u.to_dict() for u in self.unsupported_features],
        }

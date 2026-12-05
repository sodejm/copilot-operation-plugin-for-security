"""Bounded HTTP, GraphQL, and WebSocket replay engine with scope and session isolation."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
import http.client
import json
import socket
import ssl
import time
from typing import Any
from urllib.parse import urljoin, urlparse

from cops.execution.redaction import StreamRedactor

from .importer import redact_headers, redact_url
from .models import (
    BlockedReplayAttempt,
    ProtocolType,
    ReplayBudget,
    ReplayRequest,
    ReplayResponse,
    ReplayTranscript,
    UnsupportedProtocolFeature,
)


class ReplayScopeError(Exception):
    """Raised when a replay request or redirect violates scope or identity allowlists."""


class ReplayBudgetError(Exception):
    """Raised when a replay request exceeds configured payload or request budgets."""


@dataclass(frozen=True)
class ReplayPolicy:
    """Scope and identity allowlist policy for bounded replay."""

    allowed_hosts: frozenset[str]
    allowed_identities: frozenset[str] = frozenset({"anonymous"})
    allow_redirects: bool = True
    follow_cross_host_redirects: bool = False
    allow_schemes: frozenset[str] = frozenset({"http", "https", "ws", "wss"})

    def validate_request(self, req: ReplayRequest) -> None:
        if req.role_id not in self.allowed_identities:
            raise ReplayScopeError(f"Identity '{req.role_id}' is not in allowed_identities")
        parsed = urlparse(req.url)
        if parsed.scheme.lower() not in self.allow_schemes:
            raise ReplayScopeError(f"Scheme '{parsed.scheme}' is not allowed")
        host = (parsed.hostname or "").lower()
        if not host or host not in {h.lower() for h in self.allowed_hosts}:
            raise ReplayScopeError(f"Host '{host}' is outside allowed_hosts")

    def validate_redirect(self, origin_url: str, next_url: str) -> None:
        origin_host = (urlparse(origin_url).hostname or "").lower()
        next_parsed = urlparse(next_url)
        next_host = (next_parsed.hostname or "").lower()
        if next_parsed.scheme.lower() not in self.allow_schemes:
            raise ReplayScopeError(f"Redirect scheme '{next_parsed.scheme}' is not allowed")
        if next_host not in {h.lower() for h in self.allowed_hosts}:
            raise ReplayScopeError(f"Redirect host '{next_host}' is outside allowed_hosts")
        if not self.follow_cross_host_redirects and next_host != origin_host:
            raise ReplayScopeError(f"Cross-host redirect from '{origin_host}' to '{next_host}' is denied")


class ReplayDispatcher(ABC):
    """Abstract transport dispatcher for bounded web/API replay."""

    @abstractmethod
    def send(self, request: ReplayRequest, timeout_seconds: float) -> ReplayResponse:
        """Dispatch a single replay request and return the observed response."""


class OfflineSyntheticWebDispatcher(ReplayDispatcher):
    """Deterministic in-memory dispatcher for offline testing of HTTP, GraphQL, and WebSocket replay."""

    def __init__(self, routes: dict[tuple[str, str], dict[str, Any]] | None = None) -> None:
        self._routes: dict[tuple[str, str], dict[str, Any]] = routes or {}
        self.dispatched: list[ReplayRequest] = []

    def register(
        self,
        method: str,
        url: str,
        *,
        status_code: int = 200,
        headers: dict[str, str] | None = None,
        body: str = "",
        ws_responses: tuple[str, ...] = (),
        role_id: str | None = None,
    ) -> None:
        key = (f"{method.upper()}:{role_id}" if role_id else method.upper(), url)
        self._routes[key] = {
            "status_code": status_code,
            "headers": headers or {},
            "body": body,
            "ws_responses": ws_responses,
        }

    def send(self, request: ReplayRequest, timeout_seconds: float) -> ReplayResponse:
        self.dispatched.append(request)
        role_key = (f"{request.method.upper()}:{request.role_id}", request.url)
        generic_key = (request.method.upper(), request.url)
        spec = self._routes.get(role_key) or self._routes.get(generic_key)
        if spec is None:
            return ReplayResponse(
                request_id=request.request_id,
                status_code=404,
                headers={"Content-Type": "application/json"},
                body_excerpt='{"error":"not_found"}',
                latency_ms=1.0,
                protocol=request.protocol,
            )
        return ReplayResponse(
            request_id=request.request_id,
            status_code=int(spec.get("status_code", 200)),
            headers=dict(spec.get("headers", {})),
            body_excerpt=str(spec.get("body", "")),
            latency_ms=1.0,
            protocol=request.protocol,
            ws_responses=tuple(spec.get("ws_responses", ())),
        )


class StandardHttpReplayDispatcher(ReplayDispatcher):
    """Standard-library HTTP/HTTPS/GraphQL dispatcher (single hop; redirects handled by BoundedReplayer)."""

    def send(self, request: ReplayRequest, timeout_seconds: float) -> ReplayResponse:
        parsed = urlparse(request.url)
        if request.protocol == ProtocolType.WEBSOCKET or parsed.scheme in {"ws", "wss"}:
            return ReplayResponse(
                request_id=request.request_id,
                status_code=0,
                protocol=request.protocol,
                error="websocket_live_transport_requires_laboratory_bridge",
            )

        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        start = time.monotonic()
        conn: http.client.HTTPConnection | None = None
        try:
            if parsed.scheme == "https":
                ctx = ssl.create_default_context()
                conn = http.client.HTTPSConnection(host, port, timeout=timeout_seconds, context=ctx)
            else:
                conn = http.client.HTTPConnection(host, port, timeout=timeout_seconds)

            body_bytes = request.body.encode("utf-8") if request.body else None
            conn.request(request.method.upper(), path, body=body_bytes, headers=request.headers)
            resp = conn.getresponse()
            raw_body = resp.read(65536).decode("utf-8", errors="replace")
            elapsed = round((time.monotonic() - start) * 1000.0, 2)
            resp_headers = {k: v for k, v in resp.getheaders()}
            return ReplayResponse(
                request_id=request.request_id,
                status_code=resp.status,
                headers=resp_headers,
                body_excerpt=raw_body[:2048],
                latency_ms=elapsed,
                protocol=request.protocol,
            )
        except (OSError, http.client.HTTPException, socket.timeout) as exc:
            elapsed = round((time.monotonic() - start) * 1000.0, 2)
            return ReplayResponse(
                request_id=request.request_id,
                status_code=0,
                latency_ms=elapsed,
                protocol=request.protocol,
                error=str(exc),
            )
        finally:
            if conn is not None:
                conn.close()


@dataclass
class _IsolatedRoleJar:
    """Isolated cookie/header state per role_id so sessions never bleed across identities."""

    cookies: dict[str, str] = field(default_factory=dict)

    def apply_to_headers(self, headers: dict[str, str]) -> dict[str, str]:
        merged = dict(headers)
        if self.cookies and "Cookie" not in merged and "cookie" not in merged:
            merged["Cookie"] = "; ".join(f"{k}={v}" for k, v in sorted(self.cookies.items()))
        return merged

    def absorb_set_cookie(self, resp_headers: dict[str, str]) -> None:
        for k, v in resp_headers.items():
            if k.lower() == "set-cookie":
                pair = v.split(";", 1)[0].strip()
                if "=" in pair:
                    cname, cval = pair.split("=", 1)
                    self.cookies[cname.strip()] = cval.strip()


class BoundedReplayer:
    """Executes bounded, scope-enforced, session-isolated replay and emits a redacted transcript."""

    def __init__(
        self,
        *,
        policy: ReplayPolicy,
        budget: ReplayBudget | None = None,
        dispatcher: ReplayDispatcher | None = None,
    ) -> None:
        self.policy = policy
        self.budget = budget or ReplayBudget()
        self.dispatcher = dispatcher or OfflineSyntheticWebDispatcher()
        self._redactor = StreamRedactor()
        self._role_jars: dict[str, _IsolatedRoleJar] = {}

    def _get_jar(self, role_id: str) -> _IsolatedRoleJar:
        if role_id not in self._role_jars:
            self._role_jars[role_id] = _IsolatedRoleJar()
        return self._role_jars[role_id]

    def replay_batch(
        self,
        requests: list[ReplayRequest],
        *,
        transcript_id: str = "tx-001",
        inventory_id: str = "inv-001",
        scope_ref: str = "ROE-DEFAULT",
    ) -> ReplayTranscript:
        transcript = ReplayTranscript(
            transcript_id=transcript_id,
            inventory_id=inventory_id,
            scope_ref=scope_ref,
            budget=self.budget,
            status="completed",
        )

        for req in requests:
            if transcript.requests_executed >= self.budget.max_requests:
                transcript.status = "budget_exhausted"
                break

            if len(req.body.encode("utf-8")) > self.budget.max_payload_bytes:
                transcript.blocked_attempts.append(
                    BlockedReplayAttempt(
                        request_id=req.request_id,
                        url=redact_url(req.url)[0],
                        role_id=req.role_id,
                        reason=f"Payload exceeds max_payload_bytes ({self.budget.max_payload_bytes})",
                    )
                )
                continue

            if len(req.ws_messages) > self.budget.max_ws_frames:
                transcript.unsupported_features.append(
                    UnsupportedProtocolFeature(
                        feature="ws_frame_budget_exceeded",
                        protocol="websocket",
                        endpoint_id=req.request_id,
                        reason=f"WebSocket frames ({len(req.ws_messages)}) exceed max_ws_frames ({self.budget.max_ws_frames})",
                    )
                )
                continue

            try:
                self.policy.validate_request(req)
            except ReplayScopeError as exc:
                transcript.blocked_attempts.append(
                    BlockedReplayAttempt(
                        request_id=req.request_id,
                        url=redact_url(req.url)[0],
                        role_id=req.role_id,
                        reason=str(exc),
                    )
                )
                continue

            jar = self._get_jar(req.role_id)
            current_url = req.url
            redirect_chain: list[str] = []
            resp: ReplayResponse | None = None

            for hop in range(self.budget.max_redirects + 1):
                if transcript.requests_executed >= self.budget.max_requests:
                    transcript.status = "budget_exhausted"
                    break

                hop_headers = jar.apply_to_headers(req.headers)
                hop_req = ReplayRequest(
                    request_id=req.request_id,
                    method=req.method,
                    url=current_url,
                    protocol=req.protocol,
                    role_id=req.role_id,
                    headers=hop_headers,
                    body=req.body,
                    graphql_operation=req.graphql_operation,
                    ws_messages=req.ws_messages,
                    provenance_ref=req.provenance_ref,
                )
                resp = self.dispatcher.send(hop_req, self.budget.timeout_seconds)
                transcript.requests_executed += 1
                jar.absorb_set_cookie(resp.headers)

                if resp.status_code in {301, 302, 303, 307, 308} and self.policy.allow_redirects:
                    location = next((v for k, v in resp.headers.items() if k.lower() == "location"), "")
                    if not location:
                        break
                    next_url = urljoin(current_url, location)
                    try:
                        self.policy.validate_redirect(current_url, next_url)
                    except ReplayScopeError as exc:
                        transcript.blocked_attempts.append(
                            BlockedReplayAttempt(
                                request_id=req.request_id,
                                url=redact_url(next_url)[0],
                                role_id=req.role_id,
                                reason=str(exc),
                            )
                        )
                        resp = ReplayResponse(
                            request_id=req.request_id,
                            status_code=resp.status_code,
                            headers=redact_headers(resp.headers, role_hint=req.role_id)[0],
                            body_excerpt="",
                            redirect_chain=tuple(redirect_chain),
                            latency_ms=resp.latency_ms,
                            protocol=req.protocol,
                            error=f"redirect_blocked: {exc}",
                        )
                        break
                    redirect_chain.append(redact_url(next_url)[0])
                    current_url = next_url
                    if hop == self.budget.max_redirects:
                        resp = ReplayResponse(
                            request_id=req.request_id,
                            status_code=resp.status_code,
                            headers=redact_headers(resp.headers, role_hint=req.role_id)[0],
                            body_excerpt="",
                            redirect_chain=tuple(redirect_chain),
                            latency_ms=resp.latency_ms,
                            protocol=req.protocol,
                            error="max_redirects_exceeded",
                        )
                        break
                    continue
                break

            if resp is not None:
                if resp.error == "websocket_live_transport_requires_laboratory_bridge":
                    transcript.unsupported_features.append(
                        UnsupportedProtocolFeature(
                            feature="websocket_live_transport",
                            protocol="websocket",
                            endpoint_id=req.request_id,
                            reason="Live WebSocket replay requires an active laboratory bridge; use OfflineSyntheticWebDispatcher for offline checks",
                        )
                    )
                redacted_req_headers, _, _ = redact_headers(req.headers, role_hint=req.role_id)
                redacted_resp_headers, _, _ = redact_headers(resp.headers, role_hint=req.role_id)
                safe_excerpt = self._redactor.redact(resp.body_excerpt)
                transcript.records.append(
                    {
                        "request_id": req.request_id,
                        "role_id": req.role_id,
                        "method": req.method,
                        "url": redact_url(req.url)[0],
                        "protocol": req.protocol.value,
                        "provenance_ref": req.provenance_ref,
                        "request_headers": redacted_req_headers,
                        "status_code": resp.status_code,
                        "response_headers": redacted_resp_headers,
                        "body_excerpt": safe_excerpt,
                        "redirect_chain": list(redirect_chain),
                        "ws_responses": list(resp.ws_responses),
                        "error": resp.error,
                    }
                )

        if transcript.blocked_attempts and transcript.requests_executed == 0 and transcript.status == "completed":
            transcript.status = "scope_blocked"
        return transcript

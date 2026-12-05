"""Importers for HTTP traffic (HAR), OpenAPI, GraphQL, and WebSocket transcripts."""

from __future__ import annotations

import hashlib
import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from .models import (
    ApplicationInventory,
    AuthScheme,
    CredentialRef,
    ProtocolType,
    RoleSession,
    UnsupportedProtocolFeature,
    WebEndpoint,
)

SENSITIVE_HEADERS = frozenset(
    {
        "authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "proxy-authorization",
    }
)

SENSITIVE_QUERY_PARAMS = frozenset(
    {
        "token",
        "access_token",
        "api_key",
        "apikey",
        "secret",
        "password",
        "session",
        "jwt",
    }
)

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_INT_RE = re.compile(r"^\d+$")


def normalize_path(path: str) -> str:
    """Normalize an HTTP path by collapsing trailing slashes and concrete numeric/UUID IDs."""
    raw = (path or "/").strip()
    if not raw.startswith("/"):
        raw = "/" + raw
    segments = [seg for seg in raw.split("/") if seg]
    normalized: list[str] = []
    for seg in segments:
        if _UUID_RE.match(seg):
            normalized.append("{uuid}")
        elif _INT_RE.match(seg):
            normalized.append("{id}")
        else:
            normalized.append(seg)
    return "/" + "/".join(normalized)


def redact_url(raw_url: str) -> tuple[str, list[CredentialRef]]:
    """Strip sensitive query parameters from a URL and return opaque credential references."""
    parsed = urlparse(raw_url)
    if not parsed.query:
        return raw_url, []
    refs: list[CredentialRef] = []
    kept: list[tuple[str, str]] = []
    for key, val in parse_qsl(parsed.query, keep_blank_values=True):
        if key.lower() in SENSITIVE_QUERY_PARAMS:
            digest = hashlib.sha256(f"query:{key}:{val}".encode("utf-8")).hexdigest()[:12]
            refs.append(
                CredentialRef(
                    ref_id=f"cred://query/{key.lower()}-{digest}",
                    scheme=AuthScheme.API_KEY,
                    location="query",
                    field_name=key,
                )
            )
            kept.append((key, "[REDACTED]"))
        else:
            kept.append((key, val))
    redacted_query = urlencode(kept)
    return urlunparse(parsed._replace(query=redacted_query)), refs


def _classify_header_scheme(name: str, value: str) -> AuthScheme:
    lname = name.lower()
    lval = value.strip().lower()
    if lname == "authorization":
        if lval.startswith("bearer "):
            return AuthScheme.BEARER_JWT
        if lval.startswith("basic "):
            return AuthScheme.BASIC
        return AuthScheme.UNKNOWN
    if lname in {"cookie", "set-cookie"}:
        return AuthScheme.COOKIE_SESSION
    if lname in {"x-api-key", "x-auth-token"}:
        return AuthScheme.API_KEY
    return AuthScheme.UNKNOWN


def redact_headers(
    headers: list[dict[str, Any]] | dict[str, str],
    *,
    role_hint: str = "imported",
) -> tuple[dict[str, str], list[CredentialRef], list[AuthScheme]]:
    """Redact sensitive HTTP headers and emit opaque CredentialRef entries."""
    items: list[tuple[str, str]] = []
    if isinstance(headers, dict):
        items = [(str(k), str(v)) for k, v in headers.items()]
    elif isinstance(headers, list):
        for entry in headers:
            if isinstance(entry, dict) and "name" in entry:
                items.append((str(entry["name"]), str(entry.get("value", ""))))

    redacted: dict[str, str] = {}
    refs: list[CredentialRef] = []
    schemes: list[AuthScheme] = []
    for name, value in items:
        lname = name.lower()
        if lname in SENSITIVE_HEADERS:
            scheme = _classify_header_scheme(name, value)
            digest = hashlib.sha256(f"{role_hint}:{lname}:{value}".encode("utf-8")).hexdigest()[:12]
            refs.append(
                CredentialRef(
                    ref_id=f"cred://{role_hint}/{lname}-{digest}",
                    scheme=scheme,
                    location="cookie" if "cookie" in lname else "header",
                    field_name=name,
                )
            )
            redacted[name] = "[REDACTED]"
            if scheme not in schemes:
                schemes.append(scheme)
        else:
            redacted[name] = value
    return redacted, refs, schemes


def _endpoint_id(method: str, norm_path: str, protocol: ProtocolType) -> str:
    digest = hashlib.sha256(f"{protocol.value}:{method.upper()}:{norm_path}".encode("utf-8")).hexdigest()[:10]
    return f"ep-{digest}"


def import_har(
    data: dict[str, Any],
    *,
    app_name: str = "imported-app",
    source_ref: str = "har",
) -> ApplicationInventory:
    """Import HTTP traffic from a HAR 1.2 JSON structure without exposing credentials."""
    inv = ApplicationInventory(inventory_id=f"inv-{hashlib.sha256(source_ref.encode()).hexdigest()[:10]}", app_name=app_name)
    log = data.get("log")
    if not isinstance(log, dict):
        inv.warnings.append("malformed_har: missing 'log' object")
        return inv

    entries = log.get("entries")
    if not isinstance(entries, list):
        inv.warnings.append("malformed_har: 'log.entries' must be a list")
        return inv

    seen: dict[tuple[str, str, str], WebEndpoint] = {}
    role_creds: dict[str, list[CredentialRef]] = {}
    role_hosts: dict[str, set[str]] = {}

    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict) or not isinstance(entry.get("request"), dict):
            inv.warnings.append(f"malformed_har_entry: index {idx} missing request object")
            continue

        req = entry["request"]
        method = str(req.get("method", "GET")).upper()
        raw_url = str(req.get("url", "")).strip()
        if not raw_url:
            inv.warnings.append(f"malformed_har_entry: index {idx} missing request.url")
            continue

        parsed = urlparse(raw_url)
        if parsed.scheme not in {"http", "https", "ws", "wss"}:
            inv.unsupported_features.append(
                UnsupportedProtocolFeature(
                    feature=f"scheme:{parsed.scheme or 'empty'}",
                    protocol=parsed.scheme or "unknown",
                    endpoint_id=f"har-entry-{idx}",
                    reason="Unsupported URL scheme in HAR entry",
                )
            )
            continue

        http_version = str(req.get("httpVersion", "")).lower()
        if "http/3" in http_version or "quic" in http_version:
            inv.unsupported_features.append(
                UnsupportedProtocolFeature(
                    feature="http3_quic",
                    protocol="http3",
                    endpoint_id=f"har-entry-{idx}",
                    reason="HTTP/3 QUIC transport is recorded as unsupported for replay",
                )
            )

        clean_url, query_refs = redact_url(raw_url)
        role_hint = str(entry.get("_role_id") or entry.get("comment") or "default").strip() or "default"
        _, header_refs, schemes = redact_headers(req.get("headers", []), role_hint=role_hint)

        resp = entry.get("response") if isinstance(entry.get("response"), dict) else {}
        _, resp_refs, _ = redact_headers(resp.get("headers", []), role_hint=role_hint)

        all_refs = query_refs + header_refs + resp_refs
        inv.redacted_credentials_count += len(all_refs)
        if all_refs:
            role_creds.setdefault(role_hint, []).extend(all_refs)
        if parsed.netloc:
            role_hosts.setdefault(role_hint, set()).add(parsed.netloc)
            base = f"{parsed.scheme}://{parsed.netloc}"
            if base not in inv.base_urls:
                inv.base_urls.append(base)

        proto = ProtocolType.WEBSOCKET if parsed.scheme in {"ws", "wss"} else (
            ProtocolType.HTTPS if parsed.scheme == "https" else ProtocolType.HTTP
        )
        if "graphql" in parsed.path.lower():
            proto = ProtocolType.GRAPHQL

        norm_path = normalize_path(parsed.path)
        params = tuple(sorted({k for k, _ in parse_qsl(parsed.query)}))
        key = (method, norm_path, proto.value)
        if key not in seen:
            seen[key] = WebEndpoint(
                endpoint_id=_endpoint_id(method, norm_path, proto),
                method=method,
                url=clean_url.split("?", 1)[0],
                normalized_path=norm_path,
                protocol=proto,
                auth_schemes=tuple(schemes) if schemes else (AuthScheme.NONE,),
                parameters=params,
                provenance_source="har",
                provenance_ref=f"{source_ref}#entry-{idx}",
            )

    inv.endpoints = list(seen.values())
    for role_id, creds in role_creds.items():
        # Deduplicate by ref_id
        dedup = list({c.ref_id: c for c in creds}.values())
        inv.roles.append(
            RoleSession(
                role_id=role_id,
                identity_name=role_id,
                credential_refs=tuple(dedup),
                allowed_hosts=tuple(sorted(role_hosts.get(role_id, set()))),
                session_isolated=True,
            )
        )
    return inv


def _map_openapi_scheme(defn: dict[str, Any]) -> AuthScheme:
    stype = str(defn.get("type", "")).lower()
    if stype == "http":
        scheme = str(defn.get("scheme", "")).lower()
        if scheme == "bearer":
            return AuthScheme.BEARER_JWT
        if scheme == "basic":
            return AuthScheme.BASIC
    elif stype == "apikey":
        if str(defn.get("in", "")).lower() == "cookie":
            return AuthScheme.COOKIE_SESSION
        return AuthScheme.API_KEY
    elif stype == "oauth2":
        return AuthScheme.OAUTH2
    elif stype == "openidconnect":
        return AuthScheme.OAUTH2
    return AuthScheme.UNKNOWN


def import_openapi(
    data: dict[str, Any],
    *,
    app_name: str | None = None,
    source_ref: str = "openapi",
) -> ApplicationInventory:
    """Import OpenAPI 3.x or Swagger 2.0 descriptions with graceful handling of malformed specs."""
    info = data.get("info") if isinstance(data.get("info"), dict) else {}
    title = app_name or str(info.get("title") or "openapi-app")
    inv = ApplicationInventory(
        inventory_id=f"inv-{hashlib.sha256(source_ref.encode()).hexdigest()[:10]}",
        app_name=title,
    )

    if not ("openapi" in data or "swagger" in data):
        inv.warnings.append("malformed_openapi: missing 'openapi' or 'swagger' version field")

    # Base URLs
    if isinstance(data.get("servers"), list):
        for srv in data["servers"]:
            if isinstance(srv, dict) and isinstance(srv.get("url"), str) and srv["url"].strip():
                inv.base_urls.append(srv["url"].strip().rstrip("/"))
    elif isinstance(data.get("host"), str) and data["host"].strip():
        schemes = data.get("schemes") if isinstance(data.get("schemes"), list) else ["https"]
        base_path = str(data.get("basePath", "")).rstrip("/")
        for sch in schemes:
            inv.base_urls.append(f"{sch}://{data['host'].strip()}{base_path}")

    base_url = inv.base_urls[0] if inv.base_urls else "https://target.local"

    # Security schemes
    sec_schemes: dict[str, AuthScheme] = {}
    components = data.get("components") if isinstance(data.get("components"), dict) else {}
    raw_schemes = components.get("securitySchemes") or data.get("securityDefinitions") or {}
    if isinstance(raw_schemes, dict):
        for name, defn in raw_schemes.items():
            if isinstance(defn, dict):
                sec_schemes[name] = _map_openapi_scheme(defn)

    paths = data.get("paths")
    if not isinstance(paths, dict):
        inv.warnings.append("malformed_openapi: 'paths' must be a JSON object")
        return inv

    http_methods = {"get", "post", "put", "patch", "delete", "head", "options"}
    for raw_path, path_item in paths.items():
        if not isinstance(path_item, dict):
            inv.warnings.append(f"malformed_openapi_path: {raw_path} is not an object")
            continue
        norm_path = normalize_path(str(raw_path))
        for method_key, op in path_item.items():
            if method_key.lower() not in http_methods:
                continue
            if not isinstance(op, dict):
                inv.warnings.append(f"malformed_openapi_operation: {method_key.upper()} {raw_path} is not an object")
                continue

            op_schemes: list[AuthScheme] = []
            sec_reqs = op.get("security") if isinstance(op.get("security"), list) else data.get("security", [])
            if isinstance(sec_reqs, list):
                for req in sec_reqs:
                    if isinstance(req, dict):
                        for sname in req:
                            mapped = sec_schemes.get(sname, AuthScheme.UNKNOWN)
                            if mapped not in op_schemes:
                                op_schemes.append(mapped)

            params: list[str] = []
            raw_params = op.get("parameters")
            if isinstance(raw_params, list):
                for p in raw_params:
                    if isinstance(p, dict) and isinstance(p.get("name"), str):
                        params.append(p["name"])
                    elif isinstance(p, dict) and "$ref" in p:
                        inv.unsupported_features.append(
                            UnsupportedProtocolFeature(
                                feature="unresolved_json_ref",
                                protocol="openapi",
                                endpoint_id=f"{method_key.upper()}:{norm_path}",
                                reason=f"External or unresolved parameter $ref: {p['$ref']}",
                            )
                        )

            proto = ProtocolType.GRAPHQL if "graphql" in norm_path.lower() else (
                ProtocolType.HTTP if base_url.startswith("http://") else ProtocolType.HTTPS
            )
            inv.endpoints.append(
                WebEndpoint(
                    endpoint_id=_endpoint_id(method_key, norm_path, proto),
                    method=method_key.upper(),
                    url=f"{base_url}{raw_path if str(raw_path).startswith('/') else '/' + str(raw_path)}",
                    normalized_path=norm_path,
                    protocol=proto,
                    auth_schemes=tuple(op_schemes) if op_schemes else (AuthScheme.NONE,),
                    parameters=tuple(sorted(set(params))),
                    provenance_source="openapi",
                    provenance_ref=f"{source_ref}#{raw_path}",
                )
            )
    return inv


def import_graphql(
    data: dict[str, Any],
    *,
    endpoint_url: str = "https://target.local/graphql",
    app_name: str = "graphql-app",
    source_ref: str = "graphql",
) -> ApplicationInventory:
    """Import GraphQL introspection JSON or operation list."""
    inv = ApplicationInventory(
        inventory_id=f"inv-{hashlib.sha256(source_ref.encode()).hexdigest()[:10]}",
        app_name=app_name,
        base_urls=[endpoint_url.rsplit("/", 1)[0]] if "/" in endpoint_url else [],
    )
    schema = data.get("data", {}).get("__schema") if isinstance(data.get("data"), dict) else data.get("__schema")
    if not isinstance(schema, dict):
        inv.warnings.append("malformed_graphql: missing '__schema' object")
        return inv

    query_name = (schema.get("queryType") or {}).get("name", "Query")
    mutation_name = (schema.get("mutationType") or {}).get("name", "Mutation")
    sub_name = (schema.get("subscriptionType") or {}).get("name")

    ops: list[str] = []
    types = schema.get("types")
    if isinstance(types, list):
        for t in types:
            if not isinstance(t, dict):
                continue
            tname = t.get("name")
            if tname in {query_name, mutation_name}:
                for field_def in t.get("fields") or []:
                    if isinstance(field_def, dict) and field_def.get("name"):
                        prefix = "query" if tname == query_name else "mutation"
                        ops.append(f"{prefix}:{field_def['name']}")
            elif sub_name and tname == sub_name:
                inv.unsupported_features.append(
                    UnsupportedProtocolFeature(
                        feature="graphql_subscription",
                        protocol="graphql",
                        endpoint_id=_endpoint_id("POST", normalize_path(urlparse(endpoint_url).path), ProtocolType.GRAPHQL),
                        reason="GraphQL subscriptions require streaming transport; modeled as unsupported for stateless HTTP replay",
                    )
                )

    norm_path = normalize_path(urlparse(endpoint_url).path)
    inv.endpoints.append(
        WebEndpoint(
            endpoint_id=_endpoint_id("POST", norm_path, ProtocolType.GRAPHQL),
            method="POST",
            url=endpoint_url,
            normalized_path=norm_path,
            protocol=ProtocolType.GRAPHQL,
            auth_schemes=(AuthScheme.UNKNOWN,),
            graphql_operations=tuple(sorted(ops)),
            provenance_source="graphql",
            provenance_ref=source_ref,
        )
    )
    return inv


def import_websocket_log(
    data: dict[str, Any],
    *,
    app_name: str = "websocket-app",
    source_ref: str = "websocket",
) -> ApplicationInventory:
    """Import WebSocket handshake and message transcript with credential redaction."""
    inv = ApplicationInventory(
        inventory_id=f"inv-{hashlib.sha256(source_ref.encode()).hexdigest()[:10]}",
        app_name=app_name,
    )
    raw_url = str(data.get("url", "")).strip()
    if not raw_url:
        inv.warnings.append("malformed_websocket_log: missing 'url'")
        return inv

    clean_url, query_refs = redact_url(raw_url)
    _, header_refs, schemes = redact_headers(data.get("headers", {}), role_hint="ws-client")
    inv.redacted_credentials_count += len(query_refs) + len(header_refs)

    parsed = urlparse(clean_url)
    norm_path = normalize_path(parsed.path)
    ep_id = _endpoint_id("GET", norm_path, ProtocolType.WEBSOCKET)

    for idx, msg in enumerate(data.get("messages") or []):
        if isinstance(msg, dict) and msg.get("opcode") == "binary":
            inv.unsupported_features.append(
                UnsupportedProtocolFeature(
                    feature="ws_binary_frame",
                    protocol="websocket",
                    endpoint_id=ep_id,
                    reason=f"Binary WebSocket frame at index {idx} cannot be replayed as text",
                )
            )

    inv.endpoints.append(
        WebEndpoint(
            endpoint_id=ep_id,
            method="GET",
            url=clean_url.split("?", 1)[0],
            normalized_path=norm_path,
            protocol=ProtocolType.WEBSOCKET,
            auth_schemes=tuple(schemes) if schemes else (AuthScheme.NONE,),
            provenance_source="websocket",
            provenance_ref=source_ref,
        )
    )
    if query_refs or header_refs:
        inv.roles.append(
            RoleSession(
                role_id="ws-client",
                identity_name="ws-client",
                credential_refs=tuple(query_refs + header_refs),
                allowed_hosts=(parsed.netloc,) if parsed.netloc else (),
                session_isolated=True,
            )
        )
    return inv


def merge_inventories(*inventories: ApplicationInventory, app_name: str = "merged-app") -> ApplicationInventory:
    """Merge multiple ApplicationInventory objects while deduplicating endpoints and preserving provenance."""
    merged = ApplicationInventory(inventory_id="inv-merged", app_name=app_name)
    seen_ep: dict[tuple[str, str, str], WebEndpoint] = {}
    seen_roles: dict[str, RoleSession] = {}

    for inv in inventories:
        for base in inv.base_urls:
            if base not in merged.base_urls:
                merged.base_urls.append(base)
        for ep in inv.endpoints:
            key = (ep.method, ep.normalized_path, ep.protocol.value)
            if key not in seen_ep:
                seen_ep[key] = ep
        for role in inv.roles:
            if role.role_id not in seen_roles:
                seen_roles[role.role_id] = role
        merged.unsupported_features.extend(inv.unsupported_features)
        merged.warnings.extend(inv.warnings)
        merged.redacted_credentials_count += inv.redacted_credentials_count

    merged.endpoints = list(seen_ep.values())
    merged.roles = list(seen_roles.values())
    return merged

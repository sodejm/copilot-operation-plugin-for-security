"""Strictly optional, read-only Wiz.io MCP client, allowlist, and evidence normalizer."""

from __future__ import annotations

import http.client
import ipaddress
import json
import os
import re
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from cops.evidence import EvidenceError, build_envelope, decode_json
from cops.evidence.canonical import canonical, digest, timestamp, utc_now
from cops.mcp_validation import MCP_SCHEMA, MCPValidationError, validate_mcp_configuration

from ..interfaces import CredentialProvider
from ..policy import Limits

READ_ONLY_TOOLS = frozenset(
    {
        "get_attack_paths",
        "get_cloud_resource",
        "get_entity",
        "get_identity_access",
        "get_issue",
        "list_attack_paths",
        "list_issues",
        "search_graph",
        "tools/list",
        "wiz_get_attack_paths",
        "wiz_get_cloud_resource",
        "wiz_get_entity",
        "wiz_get_identity_access",
        "wiz_get_issue",
        "wiz_list_attack_paths",
        "wiz_list_issues",
        "wiz_search_graph",
    }
)

_MUTATING_TOKENS = (
    "archive",
    "create",
    "delete",
    "disable",
    "dismiss",
    "enable",
    "exec",
    "grant",
    "modify",
    "mutate",
    "patch",
    "post",
    "put",
    "remediate",
    "revoke",
    "run",
    "set",
    "update",
    "write",
)
_ENV_PLACEHOLDER = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}")
_SENSITIVE_KEY = re.compile(r"(?:auth|token|secret|key|password|credential)", re.IGNORECASE)
_DISALLOWED_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$")


@dataclass(frozen=True)
class WizMcpConfig:
    """Validated, secret-free Wiz MCP server configuration."""

    server_name: str
    transport_type: str  # "streamable-http", "sse", or "stdio"
    url: str | None = None
    headers: dict[str, str] | None = None
    command: str | None = None
    args: tuple[str, ...] = ()
    env: dict[str, str] | None = None
    cwd: str | None = None
    root: Path | None = None


def _is_loopback_host(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host.lower() == "localhost"


def _has_literal_secret(key: str, value: str) -> bool:
    if not _SENSITIVE_KEY.search(key):
        return False
    cleaned = value.strip()
    if not cleaned:
        return False
    # Placeholder syntax like "${WIZ_MCP_TOKEN}" or "Bearer ${WIZ_MCP_TOKEN}" is safe.
    stripped = cleaned
    if stripped.lower().startswith("bearer "):
        stripped = stripped[7:].strip()
    return not bool(_ENV_PLACEHOLDER.fullmatch(stripped))


def _validate_secret_free_config(server: dict[str, Any]) -> None:
    for section in ("headers", "env"):
        mapping = server.get(section) or {}
        for key, value in mapping.items():
            if _has_literal_secret(key, value):
                raise EvidenceError("raw_secret_forbidden")


def _resolve_placeholders(mapping: dict[str, str] | None, *, env_source: dict[str, str] | None = None) -> dict[str, str]:
    if not mapping:
        return {}
    environ = env_source if env_source is not None else os.environ
    resolved: dict[str, str] = {}
    for key, value in mapping.items():
        if "${" in value:
            def _sub(match: re.Match[str]) -> str:
                var = match.group(0)[2:-1]
                if var not in environ or not environ[var]:
                    raise EvidenceError("authentication")
                val = environ[var]
                if "\r" in val or "\n" in val or "\0" in val:
                    raise EvidenceError("authentication")
                return val

            resolved[key] = _ENV_PLACEHOLDER.sub(_sub, value)
        else:
            resolved[key] = value
    return resolved


def validate_read_only_tool(tool_name: str) -> str:
    """Fail closed unless tool_name is on the strict read-only allowlist."""
    if not isinstance(tool_name, str) or not tool_name or len(tool_name) > 128:
        raise EvidenceError("tool_not_allowed")
    lowered = tool_name.lower()
    tokens = [tok for tok in re.split(r"[^a-z0-9]+", lowered) if tok]
    if any(tok in _MUTATING_TOKENS for tok in tokens):
        raise EvidenceError("tool_not_allowed")
    if tool_name not in READ_ONLY_TOOLS:
        raise EvidenceError("tool_not_allowed")
    return tool_name


def load_wiz_mcp_config(
    mcp_config_path: Path | str | None = None,
    *,
    server_name: str = "wiz-mcp",
    root: Path | None = None,
    explicit_config: dict[str, Any] | None = None,
    allow_raw_test_headers: bool = False,
) -> tuple[str, WizMcpConfig | None, str | None]:
    """Discover and validate optional Wiz MCP config without making network calls.

    Returns (status, config, error_code) where status is one of:
    - "configured": validated config ready for bounded read-only calls
    - "optional_unconfigured": no MCP config or no server entry (safe offline default)
    - "unavailable": config exists but failed validation or contains forbidden fields
    """
    effective_root = (root or Path.cwd()).resolve()
    document: dict[str, Any] | None = None
    location = "explicit_config"

    if explicit_config is not None:
        if not isinstance(explicit_config, dict):
            return "unavailable", None, "invalid_mcp_config"
        if "mcpServers" in explicit_config:
            document = explicit_config
        else:
            document = {"$schema": MCP_SCHEMA, "mcpServers": {server_name: explicit_config}}
    elif mcp_config_path is not None:
        cfg_path = Path(mcp_config_path)
        if not cfg_path.is_file():
            return "optional_unconfigured", None, None
        location = str(cfg_path)
        try:
            raw = cfg_path.read_bytes()
            if len(raw) > 262144:
                return "unavailable", None, "payload_limit"
            document = decode_json(raw, max_bytes=262144, max_depth=16)
        except (OSError, EvidenceError):
            return "unavailable", None, "invalid_mcp_config"
    else:
        return "optional_unconfigured", None, None

    if not isinstance(document, dict) or not isinstance(document.get("mcpServers"), dict):
        return "unavailable", None, "invalid_mcp_config"
    if server_name not in document["mcpServers"]:
        return "optional_unconfigured", None, None

    # Validate the target server entry (and whole document when full schema provided).
    try:
        if "$schema" in document:
            validate_mcp_configuration(document, location, effective_root)
        else:
            validate_mcp_configuration(
                {"$schema": MCP_SCHEMA, "mcpServers": {server_name: document["mcpServers"][server_name]}},
                location,
                effective_root,
            )
        server = document["mcpServers"][server_name]
        if not allow_raw_test_headers:
            _validate_secret_free_config(server)
    except (MCPValidationError, EvidenceError) as exc:
        code = exc.code if isinstance(exc, EvidenceError) else "invalid_mcp_config"
        return "unavailable", None, code

    kind = server["type"]
    if kind in {"streamable-http", "sse"}:
        return (
            "configured",
            WizMcpConfig(
                server_name=server_name,
                transport_type=kind,
                url=server["url"],
                headers=dict(server.get("headers", {})),
                root=effective_root,
            ),
            None,
        )
    return (
        "configured",
        WizMcpConfig(
            server_name=server_name,
            transport_type="stdio",
            command=server["command"],
            args=tuple(server.get("args", ())),
            env=dict(server.get("env", {})),
            cwd=server.get("cwd"),
            root=effective_root,
        ),
        None,
    )


def _normalize_utc(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text.endswith("+00:00"):
        text = text[:-6] + "Z"
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{7,}Z", text):
        head, tail = text.split(".", 1)
        text = f"{head}.{tail[:6]}Z"
    if not _UTC_RE.fullmatch(text):
        return None
    try:
        timestamp(text)
    except EvidenceError:
        return None
    return text


def normalize_wiz_mcp_result(
    result: Any,
    *,
    tool_name: str,
    tenant: str,
    scope: list[str],
    acquisition_id: str,
    request_fingerprint: str,
    limits: Limits | None = None,
    acquired_at: str | None = None,
) -> dict[str, Any]:
    """Validate and normalize untrusted Wiz MCP JSON output into cops.evidence/v1 + quarantine."""
    limits = limits or Limits()
    validate_read_only_tool(tool_name)
    canonical(result, max_bytes=limits.response_bytes, max_depth=limits.depth)

    if not isinstance(result, dict):
        raise EvidenceError("schema_drift")
    if result.get("isError") is True:
        raise EvidenceError("transport")

    items: list[Any] | None = None
    structured = result.get("structuredContent")
    if isinstance(structured, dict):
        for key in ("items", "records", "nodes", "issues", "paths", "entities"):
            if key in structured:
                if not isinstance(structured[key], list):
                    raise EvidenceError("schema_drift")
                items = structured[key]
                break
        if items is None and "id" in structured:
            items = [structured]
    if items is None and isinstance(result.get("content"), list):
        extracted: list[Any] = []
        for entry in result["content"]:
            if not isinstance(entry, dict):
                raise EvidenceError("schema_drift")
            if entry.get("type") == "json" and "json" in entry:
                payload = entry["json"]
            elif entry.get("type") == "text" and isinstance(entry.get("text"), str):
                payload = decode_json(
                    entry["text"].encode("utf-8"),
                    max_bytes=limits.response_bytes,
                    max_depth=limits.depth,
                )
            else:
                raise EvidenceError("schema_drift")
            if isinstance(payload, list):
                extracted.extend(payload)
            elif isinstance(payload, dict):
                found_list = False
                for key in ("items", "records", "nodes", "issues", "paths", "entities"):
                    if key in payload:
                        if not isinstance(payload[key], list):
                            raise EvidenceError("schema_drift")
                        extracted.extend(payload[key])
                        found_list = True
                        break
                if not found_list:
                    extracted.append(payload)
            else:
                raise EvidenceError("schema_drift")
        items = extracted

    if items is None:
        raise EvidenceError("schema_drift")

    stamp = acquired_at or utc_now()
    envelopes: list[dict[str, Any]] = []
    quarantine: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    truncated = False

    for index, raw_item in enumerate(items):
        if len(envelopes) >= limits.records:
            truncated = True
            quarantine.append({"index": index, "reason": "record_limit"})
            continue
        if not isinstance(raw_item, dict):
            quarantine.append({"index": index, "reason": "invalid_record_shape"})
            continue
        item_tenant = raw_item.get("tenantId") or raw_item.get("tenant_id") or raw_item.get("tenant")
        if item_tenant is not None and str(item_tenant) != tenant:
            quarantine.append({"index": index, "reason": "tenant_mismatch"})
            continue
        raw_id = raw_item.get("id") or raw_item.get("node_id") or raw_item.get("issue_id") or raw_item.get("entity_id")
        if not isinstance(raw_id, str) or not 1 <= len(raw_id) <= 512 or _DISALLOWED_CONTROL.search(raw_id):
            quarantine.append({"index": index, "reason": "missing_or_invalid_identity"})
            continue
        observed_at = _normalize_utc(
            raw_item.get("observed_at")
            or raw_item.get("updatedAt")
            or raw_item.get("createdAt")
            or raw_item.get("timestamp")
        )
        try:
            envelope = build_envelope(
                acquisition_id=acquisition_id,
                product="wiz-mcp",
                api=f"mcp/{tool_name}",
                tenant=tenant,
                scope=scope,
                identity=raw_id,
                locator=f"wiz-mcp:{tool_name}:{raw_id}",
                payload=raw_item,
                acquired_at=stamp,
                transformed_at=stamp,
                request_fingerprint=request_fingerprint,
                page=1,
                observed_at=observed_at,
                max_bytes=limits.record_bytes,
                max_depth=limits.depth,
            )
        except EvidenceError as exc:
            quarantine.append({"index": index, "reason": exc.code})
            continue

        if envelope["record_id"] in seen_ids:
            quarantine.append({"index": index, "reason": "duplicate_record"})
            continue
        seen_ids.add(envelope["record_id"])
        envelopes.append(envelope)

    return {
        "schema_version": "cops.wiz-mcp-normalized/v1",
        "tool": tool_name,
        "envelopes": envelopes,
        "quarantine": quarantine,
        "reconciliation": {
            "raw": len(items),
            "accepted": len(envelopes),
            "quarantined": len(quarantine),
            "rejected": 0,
        },
        "truncated": truncated,
        "uncertainty": [
            "MCP tool payloads originate from an external server and are treated as untrusted input.",
            "Live Wiz MCP schemas are unverified against vendor documentation until explicitly pinned.",
        ],
    }


class WizMcpClient:
    """Bounded stdlib JSON-RPC 2.0 client for optional read-only Wiz MCP servers."""

    def __init__(
        self,
        config: WizMcpConfig,
        *,
        limits: Limits | None = None,
        credentials: CredentialProvider | None = None,
        env_source: dict[str, str] | None = None,
    ) -> None:
        self.config = config
        self.limits = limits or Limits()
        self._credentials = credentials
        self._env_source = env_source
        self._req_counter = 0

    def call_tool(self, tool_name: str, arguments: dict[str, Any] | None = None) -> Any:
        validate_read_only_tool(tool_name)
        args = arguments or {}
        if not isinstance(args, dict):
            raise EvidenceError("invalid_contract")
        canonical(args, max_bytes=min(self.limits.record_bytes, 262144), max_depth=self.limits.depth)

        self._req_counter += 1
        rpc_id = self._req_counter
        method = "tools/list" if tool_name == "tools/list" else "tools/call"
        params = {} if tool_name == "tools/list" else {"name": tool_name, "arguments": args}
        payload = canonical(
            {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "method": method,
                "params": params,
            },
            max_bytes=262144,
            max_depth=self.limits.depth,
        )

        if self.config.transport_type in {"streamable-http", "sse"}:
            return self._call_http(payload, rpc_id)
        if self.config.transport_type == "stdio":
            return self._call_stdio(payload, rpc_id)
        raise EvidenceError("unsafe_destination")

    def _call_http(self, payload: bytes, expected_id: int) -> Any:
        assert self.config.url is not None
        parts = urlsplit(self.config.url)
        host = parts.hostname or ""
        port = parts.port
        is_loopback = _is_loopback_host(host)
        if parts.scheme == "http" and not is_loopback:
            raise EvidenceError("unsafe_destination")
        if parts.scheme not in {"https", "http"} or not host:
            raise EvidenceError("unsafe_destination")

        headers = _resolve_placeholders(self.config.headers, env_source=self._env_source)
        if self._credentials is not None:
            cred_headers = self._credentials.headers(refresh=False)
            if not isinstance(cred_headers, dict) or any(
                not isinstance(k, str) or not isinstance(v, str) or "\r" in v or "\n" in v
                for k, v in cred_headers.items()
            ):
                raise EvidenceError("authentication")
            headers.update(cred_headers)

        headers["Content-Type"] = "application/json"
        headers["Accept"] = "application/json"
        headers["Accept-Encoding"] = "identity"

        target = (parts.path or "/") + ("?" + parts.query if parts.query else "")
        deadline = time.monotonic() + self.limits.request_seconds
        connection = None
        try:
            if parts.scheme == "https":
                connection = http.client.HTTPSConnection(host, port=port, timeout=self.limits.request_seconds)
            else:
                connection = http.client.HTTPConnection(host, port=port, timeout=self.limits.request_seconds)
            connection.request("POST", target, body=payload, headers=headers)
            headers = {}
            response = connection.getresponse()
            if response.status in (301, 302, 303, 307, 308):
                raise EvidenceError("unsafe_destination")
            if response.status == 401 or response.status == 403:
                raise EvidenceError("authentication")
            if response.status != 200:
                raise EvidenceError("transport")
            if response.getheader("Content-Encoding", "identity").lower() != "identity":
                raise EvidenceError("response_limit")
            length = response.getheader("Content-Length")
            if length is not None and (not length.isdecimal() or int(length) > self.limits.response_bytes):
                raise EvidenceError("response_limit")
            body = bytearray()
            while True:
                if time.monotonic() >= deadline:
                    raise EvidenceError("request_timeout")
                chunk = response.read1(min(65536, self.limits.response_bytes - len(body) + 1))
                if not chunk:
                    break
                body.extend(chunk)
                if len(body) > self.limits.response_bytes:
                    raise EvidenceError("response_limit")
            if length is not None and len(body) != int(length):
                raise EvidenceError("transport")
        except EvidenceError:
            raise
        except TimeoutError:
            raise EvidenceError("request_timeout") from None
        except Exception:
            raise EvidenceError("transport") from None
        finally:
            if connection is not None:
                connection.close()

        return self._decode_rpc_response(bytes(body), expected_id)

    def _call_stdio(self, payload: bytes, expected_id: int) -> Any:
        assert self.config.command is not None
        root = (self.config.root or Path.cwd()).resolve()
        cmd = self.config.command
        if cmd.startswith("./"):
            resolved_cmd = (root / cmd).resolve()
            if not resolved_cmd.is_relative_to(root) or not resolved_cmd.is_file():
                raise EvidenceError("unsafe_destination")
            cmd_token = str(resolved_cmd)
        else:
            cmd_token = cmd

        cwd_path = root
        if self.config.cwd is not None:
            if self.config.cwd.startswith("./"):
                cwd_path = (root / self.config.cwd).resolve()
                if not cwd_path.is_relative_to(root) or not cwd_path.is_dir():
                    raise EvidenceError("unsafe_destination")

        env_vars = _resolve_placeholders(self.config.env, env_source=self._env_source)
        child_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
        child_env.update(env_vars)

        line = payload if payload.endswith(b"\n") else payload + b"\n"
        proc = subprocess.Popen(
            [cmd_token, *self.config.args],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(cwd_path),
            env=child_env,
            shell=False,
        )
        assert proc.stdin is not None and proc.stdout is not None
        timed_out = threading.Event()

        def _kill() -> None:
            timed_out.set()
            try:
                proc.kill()
            except OSError:
                pass

        timer = threading.Timer(self.limits.request_seconds, _kill)
        timer.daemon = True
        timer.start()
        try:
            proc.stdin.write(line)
            proc.stdin.flush()
            proc.stdin.close()

            buf = bytearray()
            while True:
                chunk = proc.stdout.read(min(65536, self.limits.response_bytes - len(buf) + 1))
                if not chunk:
                    break
                buf.extend(chunk)
                if len(buf) > self.limits.response_bytes:
                    proc.kill()
                    raise EvidenceError("response_limit")
                if b"\n" in buf:
                    break
            proc.wait(timeout=max(0.05, min(1.0, self.limits.request_seconds)))
        except subprocess.TimeoutExpired:
            proc.kill()
            raise EvidenceError("request_timeout") from None
        finally:
            timer.cancel()
            try:
                proc.stdout.close()
                if proc.stderr is not None:
                    proc.stderr.close()
            except OSError:
                pass

        if timed_out.is_set():
            raise EvidenceError("request_timeout")
        first_line = bytes(buf).splitlines()[0] if bytes(buf).splitlines() else b""
        if not first_line:
            raise EvidenceError("transport")
        return self._decode_rpc_response(first_line, expected_id)

    def _decode_rpc_response(self, raw: bytes, expected_id: int) -> Any:
        message = decode_json(raw, max_bytes=self.limits.response_bytes, max_depth=self.limits.depth)
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0" or message.get("id") != expected_id:
            raise EvidenceError("schema_drift")
        if "error" in message:
            raise EvidenceError("transport")
        if "result" not in message:
            raise EvidenceError("schema_drift")
        return message["result"]


class WizMcpAdapter:
    """Optional, fail-closed Wiz.io MCP adapter for read-only defensive enrichment."""

    name = "wiz-mcp"
    version = "1"
    product = "wiz-mcp"

    def __init__(
        self,
        *,
        mcp_config_path: Path | str | None = None,
        server_name: str = "wiz-mcp",
        root: Path | None = None,
        explicit_config: dict[str, Any] | None = None,
        limits: Limits | None = None,
        credentials: CredentialProvider | None = None,
        env_source: dict[str, str] | None = None,
        allow_raw_test_headers: bool = False,
    ) -> None:
        self.limits = limits or Limits()
        self._credentials = credentials
        self._env_source = env_source
        self._status, self.config, self.error_code = load_wiz_mcp_config(
            mcp_config_path,
            server_name=server_name,
            root=root,
            explicit_config=explicit_config,
            allow_raw_test_headers=allow_raw_test_headers,
        )

    def status(self) -> dict[str, Any]:
        return {
            "adapter": "wiz_mcp",
            "status": self._status,
            "error_code": self.error_code,
            "read_only": True,
            "transport": self.config.transport_type if self.config else None,
            "allowed_tools": sorted(READ_ONLY_TOOLS),
        }

    def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        *,
        tenant: str,
        scope: list[str],
        acquisition_id: str = "wiz-mcp-local",
    ) -> dict[str, Any]:
        validate_read_only_tool(tool_name)
        if self._status != "configured" or self.config is None:
            raise EvidenceError(self.error_code or "optional_unconfigured")
        if not isinstance(tenant, str) or not tenant or not isinstance(scope, list) or not scope:
            raise EvidenceError("invalid_scope")

        client = WizMcpClient(
            self.config,
            limits=self.limits,
            credentials=self._credentials,
            env_source=self._env_source,
        )
        raw_result = client.call_tool(tool_name, arguments)
        req_fp = digest({"adapter": self.name, "tool": tool_name, "arguments": arguments or {}, "tenant": tenant, "scope": scope})
        return normalize_wiz_mcp_result(
            raw_result,
            tool_name=tool_name,
            tenant=tenant,
            scope=scope,
            acquisition_id=acquisition_id,
            request_fingerprint=req_fp,
            limits=self.limits,
        )

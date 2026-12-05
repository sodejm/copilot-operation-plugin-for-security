"""Offline-safe optional adapter readiness registry for attack-path-workbench."""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .._runtime.cops.evidence.canonical import EvidenceError, decode_json

ADAPTER_IDS = ("offline_export", "azure", "sentinel", "splunk", "wiz_mcp")

_MCP_SCHEMA = "https://agent-plugins.org/schemas/1.0.0/mcp.schema.json"
_EXECUTABLE_RE = re.compile(r"^[A-Za-z0-9_.+-]+$")
_HEADER_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?))+$"
)
_ENV_PLACEHOLDER = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}")
_SENSITIVE_KEY = re.compile(r"(?:auth|token|secret|key|password|credential)", re.IGNORECASE)
_ALLOWED_LA_ORIGINS = frozenset(
    {
        "api.loganalytics.io",
        "api.loganalytics.azure.us",
        "api.loganalytics.azure.cn",
        "api.loganalytics.azure.eaglex.ic.gov",
        "api.loganalytics.microsoft.scloud",
    }
)
_BLOCKED_HOSTS = frozenset(
    {"localhost", "localhost.localdomain", "metadata", "metadata.google.internal", "metadata.azure.internal", "instance-data"}
)
_BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".localdomain", ".arpa")
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


def _is_secret_free_mapping(mapping: dict[str, Any]) -> bool:
    for key, value in mapping.items():
        if not isinstance(key, str) or not isinstance(value, str):
            return False
        if _SENSITIVE_KEY.search(key):
            cleaned = value.strip()
            if cleaned:
                if cleaned.lower().startswith("bearer "):
                    cleaned = cleaned[7:].strip()
                if not _ENV_PLACEHOLDER.fullmatch(cleaned):
                    return False
    return True


def _validate_mcp_server_entry(document: Any, server_name: str) -> tuple[str, str | None, str | None]:
    if not isinstance(document, dict) or not isinstance(document.get("mcpServers"), dict):
        return "unavailable", None, "invalid_mcp_config"
    if "$schema" in document and (
        set(document) != {"$schema", "mcpServers"} or document["$schema"] != _MCP_SCHEMA
    ):
        return "unavailable", None, "invalid_mcp_config"
    if server_name not in document["mcpServers"]:
        return "optional_unconfigured", None, None

    server = document["mcpServers"][server_name]
    if not isinstance(server, dict):
        return "unavailable", None, "invalid_mcp_config"

    kind = server.get("type")
    if kind in {"streamable-http", "sse"}:
        if not {"type", "url"} <= set(server) or set(server) - {"type", "url", "headers"}:
            return "unavailable", None, "invalid_mcp_config"
        url_val = server["url"]
        if not isinstance(url_val, str) or any(ord(c) <= 32 or c == "\\" for c in url_val):
            return "unavailable", None, "unsafe_destination"
        try:
            parts = urlsplit(url_val)
            host, port = parts.hostname, parts.port
        except ValueError:
            return "unavailable", None, "unsafe_destination"
        if not host or port == 0 or parts.username or parts.password or parts.fragment:
            return "unavailable", None, "unsafe_destination"
        if parts.scheme != "https":
            try:
                is_loopback = ipaddress.ip_address(host).is_loopback
            except ValueError:
                is_loopback = host.lower() == "localhost"
            if parts.scheme != "http" or not is_loopback:
                return "unavailable", None, "unsafe_destination"
        headers = server.get("headers", {})
        if (
            not isinstance(headers, dict)
            or any(
                not isinstance(k, str)
                or not _HEADER_RE.fullmatch(k)
                or not isinstance(v, str)
                or "\r" in v
                or "\n" in v
                for k, v in headers.items()
            )
            or len({k.lower() for k in headers}) != len(headers)
        ):
            return "unavailable", None, "invalid_mcp_config"
        if not _is_secret_free_mapping(headers):
            return "unavailable", None, "raw_secret_forbidden"
        return "configured", kind, None

    if kind == "stdio":
        if not {"type", "command"} <= set(server) or set(server) - {"type", "command", "args", "env", "cwd"}:
            return "unavailable", None, "invalid_mcp_config"
        cmd = server["command"]
        if not isinstance(cmd, str) or not cmd:
            return "unavailable", None, "invalid_mcp_config"
        if cmd.startswith("./"):
            if ".." in Path(cmd).parts:
                return "unavailable", None, "unsafe_destination"
        elif not _EXECUTABLE_RE.fullmatch(cmd):
            return "unavailable", None, "invalid_mcp_config"
        args = server.get("args", [])
        if not isinstance(args, list) or any(not isinstance(a, str) for a in args):
            return "unavailable", None, "invalid_mcp_config"
        env = server.get("env", {})
        if not isinstance(env, dict) or any(
            not isinstance(k, str)
            or not k
            or "=" in k
            or "\0" in k
            or k.casefold() in {"plugin_root", "plugin_data"}
            or not isinstance(v, str)
            or "\0" in v
            for k, v in env.items()
        ) or len({k.casefold() for k in env}) != len(env):
            return "unavailable", None, "invalid_mcp_config"
        if not _is_secret_free_mapping(env):
            return "unavailable", None, "raw_secret_forbidden"
        return "configured", "stdio", None

    return "unavailable", None, "invalid_mcp_config"


def _validate_splunk_origin_syntax(origin: Any) -> bool:
    if (
        not isinstance(origin, str)
        or not origin
        or len(origin) > 260
        or any(ord(c) <= 0x20 or ord(c) >= 0x7F for c in origin)
        or any(c in origin for c in ("/", "?", "#", "@", "\\"))
        or "://" in origin
    ):
        return False
    parsed = urlsplit(f"https://{origin}")
    host = parsed.hostname
    try:
        port = parsed.port
    except ValueError:
        return False
    if not host or (port is not None and not 1 <= port <= 65535):
        return False
    host = host.lower()
    if host in _BLOCKED_HOSTS or host.endswith(_BLOCKED_SUFFIXES):
        return False
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        return bool(_HOST_RE.fullmatch(host))
    if (
        not ip_obj.is_global
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_private
    ):
        return False
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NET:
        return False
    return True


class AdapterRegistry:
    """Catalogs offline and optional read-only adapters without network I/O."""

    def __init__(
        self,
        mcp_config_path: Path | str | None = None,
        *,
        server_name: str = "wiz-mcp",
        explicit_configs: dict[str, dict[str, Any]] | None = None,
    ) -> None:
        self._mcp_config_path = Path(mcp_config_path) if mcp_config_path is not None else None
        self._server_name = server_name
        self._explicit = dict(explicit_configs or {})
        self._statuses = self._evaluate()

    def _evaluate(self) -> dict[str, dict[str, Any]]:
        statuses: dict[str, dict[str, Any]] = {
            "offline_export": {
                "adapter_id": "offline_export",
                "readiness": "ready",
                "live_integration": "not_applicable",
                "offline_import": "ready",
                "read_only": True,
                "network_calls": False,
                "error_code": None,
                "notes": "Default offline manifest, graph, and export normalizer.",
            },
            "azure": self._eval_azure(),
            "sentinel": self._eval_sentinel(),
            "splunk": self._eval_splunk(),
            "wiz_mcp": self._eval_wiz_mcp(),
        }
        return statuses

    def _eval_azure(self) -> dict[str, Any]:
        cfg = self._explicit.get("azure")
        if cfg is not None:
            if not isinstance(cfg, dict) or not _UUID_RE.fullmatch(str(cfg.get("tenant", ""))):
                return {
                    "adapter_id": "azure",
                    "readiness": "unavailable",
                    "live_integration": "unverified",
                    "offline_import": "ready",
                    "read_only": True,
                    "network_calls": False,
                    "error_code": "invalid_scope",
                    "notes": "Explicit Azure connector configuration failed validation.",
                }
            readiness = "configured"
        else:
            readiness = "plan_only"
        return {
            "adapter_id": "azure",
            "readiness": readiness,
            "live_integration": "unverified",
            "offline_import": "ready",
            "read_only": True,
            "network_calls": False,
            "error_code": None,
            "notes": "Offline Graph/ARM/ARG bundle analysis ready; live collection emits bounded read-only plans.",
        }

    def _eval_sentinel(self) -> dict[str, Any]:
        cfg = self._explicit.get("sentinel")
        if cfg is None:
            return {
                "adapter_id": "sentinel",
                "readiness": "optional_unconfigured",
                "live_integration": "unverified",
                "offline_import": "ready",
                "read_only": True,
                "network_calls": False,
                "error_code": None,
                "notes": "Offline Sentinel KQL JSON/CSV import and query planning ready; live workspace queries are opt-in.",
            }
        if (
            not isinstance(cfg, dict)
            or not _UUID_RE.fullmatch(str(cfg.get("tenant", "")))
            or not _UUID_RE.fullmatch(str(cfg.get("workspace_id", "")))
            or cfg.get("origin", "api.loganalytics.io") not in _ALLOWED_LA_ORIGINS
        ):
            return {
                "adapter_id": "sentinel",
                "readiness": "unavailable",
                "live_integration": "unverified",
                "offline_import": "ready",
                "read_only": True,
                "network_calls": False,
                "error_code": "unsafe_destination",
                "notes": "Sentinel connector configuration failed scope or origin validation.",
            }
        return {
            "adapter_id": "sentinel",
            "readiness": "configured",
            "live_integration": "unverified",
            "offline_import": "ready",
            "read_only": True,
            "network_calls": False,
            "error_code": None,
            "notes": "Sentinel Log Analytics read-only query configuration validated (no network call made).",
        }

    def _eval_splunk(self) -> dict[str, Any]:
        cfg = self._explicit.get("splunk")
        if cfg is None:
            return {
                "adapter_id": "splunk",
                "readiness": "optional_unconfigured",
                "live_integration": "unverified",
                "offline_import": "ready",
                "read_only": True,
                "network_calls": False,
                "error_code": None,
                "notes": "Offline Splunk JSON/CSV import and SPL planning ready; live Splunk retrieval is opt-in.",
            }
        if (
            not isinstance(cfg, dict)
            or not _validate_splunk_origin_syntax(cfg.get("instance_origin"))
            or not _is_secret_free_mapping(cfg)
        ):
            return {
                "adapter_id": "splunk",
                "readiness": "unavailable",
                "live_integration": "unverified",
                "offline_import": "ready",
                "read_only": True,
                "network_calls": False,
                "error_code": "unsafe_destination",
                "notes": "Splunk connector configuration failed SSRF origin or secret-hygiene validation.",
            }
        return {
            "adapter_id": "splunk",
            "readiness": "configured",
            "live_integration": "unverified",
            "offline_import": "ready",
            "read_only": True,
            "network_calls": False,
            "error_code": None,
            "notes": "Splunk read-only search configuration validated (no network call made).",
        }

    def _eval_wiz_mcp(self) -> dict[str, Any]:
        cfg = self._explicit.get("wiz_mcp")
        transport = None
        if cfg is not None:
            doc = cfg if isinstance(cfg, dict) and "mcpServers" in cfg else {"$schema": _MCP_SCHEMA, "mcpServers": {self._server_name: cfg}}
            readiness, transport, error_code = _validate_mcp_server_entry(doc, self._server_name)
        elif self._mcp_config_path is not None:
            if not self._mcp_config_path.is_file():
                readiness, error_code = "optional_unconfigured", None
            else:
                try:
                    raw = self._mcp_config_path.read_bytes()
                    doc = decode_json(raw, max_bytes=262144, max_depth=16)
                    readiness, transport, error_code = _validate_mcp_server_entry(doc, self._server_name)
                except (OSError, EvidenceError):
                    readiness, error_code = "unavailable", "invalid_mcp_config"
        else:
            readiness, error_code = "optional_unconfigured", None

        return {
            "adapter_id": "wiz_mcp",
            "readiness": readiness,
            "live_integration": "unverified",
            "offline_import": "ready",
            "read_only": True,
            "network_calls": False,
            "transport": transport,
            "error_code": error_code,
            "notes": "Optional read-only Wiz.io MCP adapter; defaults to offline-safe optional_unconfigured.",
        }

    def status(self, adapter_id: str) -> dict[str, Any]:
        if adapter_id not in self._statuses:
            raise KeyError(f"unknown adapter: {adapter_id}")
        return dict(self._statuses[adapter_id])

    def list_statuses(self) -> list[dict[str, Any]]:
        return [dict(self._statuses[name]) for name in ADAPTER_IDS]

    def summary(self) -> dict[str, Any]:
        return {
            "schema_version": "attackpath.adapter_registry/v1",
            "offline_default_safe": True,
            "network_calls_executed": False,
            "adapters": {name: dict(self._statuses[name]) for name in ADAPTER_IDS},
        }


def get_adapter_registry(
    mcp_config_path: Path | str | None = None,
    *,
    server_name: str = "wiz-mcp",
    explicit_configs: dict[str, dict[str, Any]] | None = None,
) -> AdapterRegistry:
    """Return a deterministic, zero-egress adapter readiness registry."""
    return AdapterRegistry(
        mcp_config_path=mcp_config_path,
        server_name=server_name,
        explicit_configs=explicit_configs,
    )

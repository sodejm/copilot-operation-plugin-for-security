"""Bounded, read-only defensive query and collection plan generator across adapters."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .._runtime.cops.evidence.canonical import EvidenceError, digest, timestamp
from ..core import query_intent
from .offline_import import AdapterError
from .registry import AdapterRegistry, _validate_splunk_origin_syntax

PLAN_ADAPTERS = ("wiz_mcp", "sentinel", "splunk", "azure")
_DISALLOWED_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def _safe_text(value: str, label: str, max_len: int = 256) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > max_len or _DISALLOWED_CONTROL.search(value):
        raise AdapterError(f"invalid_{label}")
    return value.strip()


def _kql_literal(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _spl_literal(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _extract_indicator_queries(
    indicators: dict[str, Any] | None,
    platform: str,
) -> list[dict[str, Any]]:
    if not isinstance(indicators, dict):
        return []
    items = indicators.get("indicators")
    if not isinstance(items, list):
        return []
    extracted: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        queries = item.get("queries")
        if isinstance(queries, dict) and platform in queries:
            raw_query = queries[platform]
            entry: dict[str, Any] = {
                "indicator_id": item.get("indicator_id"),
                "rule": item.get("rule_or_relation") or item.get("rule"),
                "signal_name": item.get("signal_name"),
            }
            if isinstance(raw_query, dict):
                if "query" in raw_query:
                    entry["query"] = raw_query["query"]
                if "intent" in raw_query:
                    entry["intent"] = raw_query["intent"]
                if "status" in raw_query:
                    entry["status"] = raw_query["status"]
                if "language" in raw_query:
                    entry["language"] = raw_query["language"]
            else:
                entry["query"] = raw_query
            extracted.append(entry)
    return extracted


def plan_collection(
    identity: str,
    *,
    scope: str,
    tenant: str | None = None,
    blast_radius: dict[str, Any] | None = None,
    indicators: dict[str, Any] | None = None,
    adapters: tuple[str, ...] | list[str] = PLAN_ADAPTERS,
    workspace_id: str | None = None,
    instance_origin: str | None = None,
    start_time: str | None = None,
    end_time: str | None = None,
    max_rows: int = 100,
    mcp_config_path: Path | str | None = None,
    explicit_configs: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Generate a deterministic, strictly read-only multi-adapter query/collection plan."""
    clean_identity = _safe_text(identity, "identity", 256)
    clean_scope = _safe_text(scope, "scope", 256)
    if tenant is not None:
        clean_tenant = _safe_text(tenant, "tenant", 128)
    else:
        clean_tenant = None

    if type(max_rows) is not int or not 1 <= max_rows <= 10000:
        raise AdapterError("invalid_limit")

    selected = list(dict.fromkeys(adapters))
    if not selected or any(name not in PLAN_ADAPTERS for name in selected):
        raise AdapterError("unsupported_adapter")

    if (start_time is None) != (end_time is None):
        raise AdapterError("invalid_time_window")
    if start_time is not None and end_time is not None:
        try:
            start_dt = timestamp(start_time)
            end_dt = timestamp(end_time)
        except EvidenceError:
            raise AdapterError("invalid_time_window") from None
        if start_dt > end_dt:
            raise AdapterError("invalid_time_window")
        window_str = f"{start_time}/{end_time}"
    else:
        window_str = "PT24H"

    if workspace_id is not None and not _UUID_RE.fullmatch(workspace_id):
        raise AdapterError("invalid_workspace_id")
    if instance_origin is not None and not _validate_splunk_origin_syntax(instance_origin):
        raise AdapterError("unsafe_destination")

    registry = AdapterRegistry(mcp_config_path=mcp_config_path, explicit_configs=explicit_configs)
    readiness = registry.summary()["adapters"]

    reachable_scopes: list[str] = []
    if isinstance(blast_radius, dict):
        reach = blast_radius.get("reachability", {})
        if isinstance(reach, dict):
            modelled = reach.get("modelled_reachable", {})
            if isinstance(modelled, dict) and isinstance(modelled.get("scopes"), list):
                reachable_scopes = [str(s) for s in modelled["scopes"][:32]]

    id_kql = _kql_literal(clean_identity)
    id_spl = _spl_literal(clean_identity)
    plans: dict[str, Any] = {}

    if "wiz_mcp" in selected:
        wiz_intents = _extract_indicator_queries(indicators, "wiz")
        base_intent = query_intent(clean_identity, clean_scope, clean_scope)
        plans["wiz_mcp"] = {
            "adapter": "wiz_mcp",
            "readiness": readiness["wiz_mcp"]["readiness"],
            "read_only": True,
            "allowed_tools": ["wiz_get_identity_access", "wiz_search_graph", "wiz_list_issues"],
            "query_intent": base_intent,
            "indicator_intents": wiz_intents,
            "limits": {"max_records": max_rows},
            "constraints": [
                "Optional MCP adapter; defaults to optional_unconfigured when mcp.json has no wiz-mcp entry.",
                "Live Wiz schema rendering remains blocked_pending_docs until vendor documentation is pinned.",
            ],
        }

    if "sentinel" in selected:
        ws = workspace_id.lower() if workspace_id else "<WORKSPACE_ID>"
        sentinel_queries = _extract_indicator_queries(indicators, "sentinel")
        if not sentinel_queries:
            sentinel_queries = [
                {
                    "indicator_id": "IND-DEFAULT-SENTINEL-SIGNIN",
                    "rule": "identity_sign_in_activity",
                    "signal_name": "Entra ID interactive and non-interactive/SP sign-ins for identity",
                    "query": (
                        f"union isfuzzy=true SigninLogs, AADServicePrincipalSignInLogs, AuditLogs\n"
                        f"| where TimeGenerated >= ago(24h)\n"
                        f"| where UserPrincipalName =~ {id_kql} or ServicePrincipalId =~ {id_kql} "
                        f"or AppId =~ {id_kql} or tostring(InitiatedBy) has {id_kql}\n"
                        f"| take {max_rows}"
                    ),
                }
            ]
        plans["sentinel"] = {
            "adapter": "sentinel",
            "readiness": readiness["sentinel"]["readiness"],
            "read_only": True,
            "method": "POST",
            "endpoint": f"https://api.loganalytics.io/v1/workspaces/{ws}/query",
            "timespan": window_str,
            "max_rows": max_rows,
            "queries": sentinel_queries,
            "constraints": [
                "Read-only Log Analytics query plan; requires explicit workspace_id and analyst authorization.",
                "Never executes Kusto management commands (.) or externaldata() calls.",
            ],
        }

    if "splunk" in selected:
        origin = instance_origin or "<SPLUNK_INSTANCE_ORIGIN>"
        splunk_queries = _extract_indicator_queries(indicators, "splunk")
        if not splunk_queries:
            splunk_queries = [
                {
                    "indicator_id": "IND-DEFAULT-SPLUNK-AUTH",
                    "rule": "identity_authentication_and_audit",
                    "signal_name": "Splunk CIM Authentication and Change audit for identity",
                    "query": (
                        f"search earliest=-24h latest=now "
                        f"(user={id_spl} OR src_user={id_spl} OR app={id_spl} OR object={id_spl}) "
                        f"| head {max_rows}"
                    ),
                }
            ]
        plans["splunk"] = {
            "adapter": "splunk",
            "readiness": readiness["splunk"]["readiness"],
            "read_only": True,
            "instance_origin": origin,
            "endpoint_template": "/services/search/jobs/{search_id}/results",
            "streaming_read_only_endpoint": "/services/search/v2/jobs/export",
            "earliest_time": start_time or "-24h",
            "latest_time": end_time or "now",
            "count": min(max_rows, 1000),
            "queries": splunk_queries,
            "constraints": [
                "Read-only Splunk query plan; instance_origin must resolve to a global IP (SSRF-validated before auth).",
                "Mutating SPL commands (delete, outputlookup, collect, sendemail, script) are rejected.",
            ],
        }

    if "azure" in selected:
        azure_queries = _extract_indicator_queries(indicators, "azure")
        plans["azure"] = {
            "adapter": "azure",
            "readiness": readiness["azure"]["readiness"],
            "read_only": True,
            "tenant": clean_tenant,
            "scopes": reachable_scopes or [clean_scope],
            "requests": [
                {
                    "product": "MicrosoftGraph",
                    "method": "GET",
                    "endpoint": "/v1.0/auditLogs/directoryAudits",
                    "permission": "AuditLog.Read.All",
                },
                {
                    "product": "MicrosoftGraph",
                    "method": "GET",
                    "endpoint": "/v1.0/auditLogs/signIns",
                    "permission": "AuditLog.Read.All",
                },
                {
                    "product": "AzureResourceGraph",
                    "method": "POST",
                    "endpoint": "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2024-04-01",
                    "permission": "Microsoft.ResourceGraph/resources/read",
                },
            ],
            "queries": azure_queries,
            "constraints": [
                "Read-only Azure Graph/ARM/ARG collection plan; zero network calls executed.",
                "Requires explicit tenant/scope authorization and cops.evidence/v1 provenance export.",
            ],
        }

    plan_id = "PLAN-" + digest(
        {
            "identity": clean_identity,
            "scope": clean_scope,
            "adapters": selected,
            "window": window_str,
            "max_rows": max_rows,
        }
    )[:16]

    return {
        "schema_version": "attackpath.collection_plan/v1",
        "plan_id": plan_id,
        "identity": clean_identity,
        "scope": clean_scope,
        "tenant": clean_tenant,
        "read_only": True,
        "network_executed": False,
        "adapter_readiness": readiness,
        "plans": plans,
        "constraints": [
            "No network calls were executed; this plan is strictly read-only and requires explicit authorization before live use.",
            "No credentials or secret values are embedded in this plan.",
        ],
    }

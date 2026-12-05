"""Plain-language orchestrator for defensive attack-path, identity blast-radius, and indicator analysis."""

from __future__ import annotations

import json
import re
import sys
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from ..preview import PreviewAction, build_execution_preview
from .classifier import route_request
from .models import RoutingDecision

SUPPORTED_ADAPTERS: tuple[str, ...] = ("wiz_mcp", "sentinel", "splunk", "azure")
SUPPORTED_PLATFORMS: tuple[str, ...] = ("sentinel", "splunk", "azure", "wiz")

_UPN_RE = re.compile(r"\b([A-Za-z0-9][A-Za-z0-9._%+-]*@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
_UUID_RE = re.compile(r"\b([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\b")
_NAMED_PRINCIPAL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:service\s+principal|managed\s+identity|identity|principal|user|account|app|application)\s+['\"]?([A-Za-z0-9][A-Za-z0-9._:/@-]{1,127})['\"]?",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:blast\s+radius\s+(?:of|for)|attack\s+paths?\s+(?:of|for))\s+['\"]?([A-Za-z0-9][A-Za-z0-9._:/@-]{1,127})['\"]?",
        re.IGNORECASE,
    ),
)
_TENANT_RE = re.compile(r"\btenant(?:\s+id)?\s+['\"]?([A-Za-z0-9._-]{2,128})['\"]?", re.IGNORECASE)
_SCOPE_RE = re.compile(
    r"\b(?:scope|subscription|resource\s+group)\s+['\"]?([A-Za-z0-9._:/-]{2,256})['\"]?",
    re.IGNORECASE,
)

_GENERIC_IDENTITY_STOPWORDS = frozenset(
    {
        "a",
        "access",
        "account",
        "all",
        "an",
        "analysis",
        "analyze",
        "and",
        "any",
        "app",
        "application",
        "are",
        "audit",
        "azure",
        "blast",
        "by",
        "can",
        "check",
        "choke",
        "cloud",
        "compromise",
        "compromised",
        "data",
        "downstream",
        "each",
        "entitlement",
        "entitlements",
        "entra",
        "environment",
        "environments",
        "every",
        "exposure",
        "for",
        "from",
        "graph",
        "how",
        "hunt",
        "hunting",
        "id",
        "identity",
        "in",
        "indicator",
        "indicators",
        "is",
        "it",
        "look",
        "managed",
        "my",
        "none",
        "of",
        "on",
        "or",
        "our",
        "overview",
        "path",
        "paths",
        "permission",
        "permissions",
        "points",
        "principal",
        "prod",
        "production",
        "radius",
        "reach",
        "reachability",
        "report",
        "resource",
        "resources",
        "risk",
        "role",
        "roles",
        "scope",
        "scopes",
        "sentinel",
        "service",
        "should",
        "some",
        "splunk",
        "staging",
        "status",
        "summary",
        "supplied",
        "tenant",
        "that",
        "the",
        "these",
        "this",
        "those",
        "to",
        "upstream",
        "user",
        "using",
        "was",
        "what",
        "when",
        "where",
        "which",
        "who",
        "with",
        "wiz",
    }
)

_ADAPTER_ALIASES: dict[str, str] = {
    "wiz": "wiz_mcp",
    "wiz-mcp": "wiz_mcp",
    "wiz_mcp": "wiz_mcp",
    "sentinel": "sentinel",
    "microsoft-sentinel": "sentinel",
    "splunk": "splunk",
    "azure": "azure",
    "entra": "azure",
    "arm": "azure",
    "arg": "azure",
    "graph": "azure",
}

_PLATFORM_ALIASES: dict[str, str] = {
    "wiz": "wiz",
    "wiz_mcp": "wiz",
    "wiz-mcp": "wiz",
    "sentinel": "sentinel",
    "microsoft-sentinel": "sentinel",
    "splunk": "splunk",
    "azure": "azure",
    "entra": "azure",
    "arm": "azure",
    "arg": "azure",
}


@dataclass(frozen=True)
class AttackPathIntent:
    """Structured defensive intent extracted from a plain-language request."""

    raw_query: str
    identity: str | None
    tenant: str | None
    scope: str | None
    adapters: tuple[str, ...]
    platforms: tuple[str, ...]
    needs_clarification: bool
    clarification_question: str | None
    routing: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _repo_root(root: Path | None) -> Path:
    return root if root is not None else Path(__file__).resolve().parents[2]


def _normalize_csv_tokens(
    values: Sequence[str] | str | None,
    aliases: dict[str, str],
    allowed: tuple[str, ...],
    label: str,
) -> tuple[str, ...]:
    if values is None:
        return ()
    raw_items: list[str] = []
    if isinstance(values, str):
        raw_items.extend(part.strip() for part in values.split(","))
    else:
        for item in values:
            raw_items.extend(part.strip() for part in str(item).split(","))
    normalized: list[str] = []
    for raw in raw_items:
        if not raw:
            continue
        mapped = aliases.get(raw.lower())
        if mapped is None or mapped not in allowed:
            raise ValueError(f"unsupported {label}: {raw}")
        if mapped not in normalized:
            normalized.append(mapped)
    return tuple(normalized)


def _extract_identity_from_text(query: str) -> str | None:
    upn_match = _UPN_RE.search(query)
    if upn_match:
        return upn_match.group(1)

    for pattern in _NAMED_PRINCIPAL_PATTERNS:
        for match in pattern.finditer(query):
            candidate = match.group(1).strip(".,;:?!'\"")
            lowered = candidate.lower()
            if not candidate or lowered in _GENERIC_IDENTITY_STOPWORDS:
                continue
            return candidate

    for uuid_match in _UUID_RE.finditer(query):
        prefix = query[max(0, uuid_match.start() - 24) : uuid_match.start()].lower()
        if "tenant" in prefix or "subscription" in prefix or "workspace" in prefix:
            continue
        return uuid_match.group(1)

    return None


def _detect_adapters_and_platforms(
    query: str,
    explicit_adapters: Sequence[str] | str | None,
    explicit_platforms: Sequence[str] | str | None,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    adapters = _normalize_csv_tokens(explicit_adapters, _ADAPTER_ALIASES, SUPPORTED_ADAPTERS, "adapter")
    platforms = _normalize_csv_tokens(explicit_platforms, _PLATFORM_ALIASES, SUPPORTED_PLATFORMS, "platform")

    lowered = query.lower()
    inferred_adapters: list[str] = []
    inferred_platforms: list[str] = []
    checks: tuple[tuple[tuple[str, ...], str, str], ...] = (
        (("wiz mcp", "wiz.io", "wiz"), "wiz_mcp", "wiz"),
        (("sentinel", "kql", "log analytics"), "sentinel", "sentinel"),
        (("splunk", "spl"), "splunk", "splunk"),
        (("azure", "entra", "microsoft graph", "resource graph", "arm", "rbac"), "azure", "azure"),
    )
    for keywords, adapter_name, platform_name in checks:
        if any(re.search(rf"\b{re.escape(keyword)}\b", lowered) for keyword in keywords):
            if adapter_name not in inferred_adapters:
                inferred_adapters.append(adapter_name)
            if platform_name not in inferred_platforms:
                inferred_platforms.append(platform_name)

    final_adapters = adapters or tuple(inferred_adapters) or SUPPORTED_ADAPTERS
    if platforms:
        final_platforms = platforms
    elif adapters:
        mapped_from_adapters = tuple(
            dict.fromkeys("wiz" if item == "wiz_mcp" else item for item in adapters)
        )
        final_platforms = mapped_from_adapters
    elif inferred_platforms:
        final_platforms = tuple(inferred_platforms)
    else:
        final_platforms = SUPPORTED_PLATFORMS

    return final_adapters, final_platforms


def _sanitize_routing_for_defensive_attack_path(decision: RoutingDecision) -> dict[str, Any]:
    """Return routing dictionary without exposing offensive RoE gates for defensive analysis."""
    payload = decision.to_dict()
    if payload.get("primary_profile") and payload["primary_profile"].get("id") == "cops-threat-hunter":
        payload["interactive_authorization_required"] = False
    return payload


def parse_attack_path_request(
    query: str,
    *,
    identity: str | None = None,
    tenant: str | None = None,
    scope: str | None = None,
    adapters: Sequence[str] | str | None = None,
    platforms: Sequence[str] | str | None = None,
    registry_path: Path | None = None,
) -> tuple[AttackPathIntent, RoutingDecision]:
    """Parse a plain-language defensive attack-path request into structured intent and routing."""
    clean_query = query.strip()
    if not clean_query and not identity:
        raise ValueError("Provide a plain-language attack-path question or --identity.")

    decision = route_request(clean_query or f"Analyze blast radius of {identity}", registry_path=registry_path)

    resolved_identity = identity.strip() if isinstance(identity, str) and identity.strip() else None
    if resolved_identity is None and clean_query:
        resolved_identity = _extract_identity_from_text(clean_query)

    resolved_tenant = tenant.strip() if isinstance(tenant, str) and tenant.strip() else None
    if resolved_tenant is None and clean_query:
        tenant_match = _TENANT_RE.search(clean_query)
        if tenant_match:
            candidate = tenant_match.group(1).strip(".,;:?!'\"")
            if candidate.lower() not in _GENERIC_IDENTITY_STOPWORDS:
                resolved_tenant = candidate

    resolved_scope = scope.strip() if isinstance(scope, str) and scope.strip() else None
    if resolved_scope is None and clean_query:
        scope_match = _SCOPE_RE.search(clean_query)
        if scope_match:
            candidate = scope_match.group(1).strip(".,;:?!'\"")
            if candidate.lower() not in _GENERIC_IDENTITY_STOPWORDS:
                resolved_scope = candidate

    resolved_adapters, resolved_platforms = _detect_adapters_and_platforms(clean_query, adapters, platforms)

    needs_clarification = resolved_identity is None
    clarification_question: str | None = None
    if needs_clarification:
        clarification_question = (
            "Which identity (for example a UPN like svc-deploy@contoso.com, service principal name, "
            "or object ID) should I analyze?"
        )

    intent = AttackPathIntent(
        raw_query=clean_query,
        identity=resolved_identity,
        tenant=resolved_tenant,
        scope=resolved_scope,
        adapters=resolved_adapters,
        platforms=resolved_platforms,
        needs_clarification=needs_clarification,
        clarification_question=clarification_question,
        routing=_sanitize_routing_for_defensive_attack_path(decision),
    )
    return intent, decision


def _load_attackpath_modules(root: Path) -> tuple[Any, Any, Any, Any]:
    workbench_root = root / "plugins" / "detection-hunting" / "attack-path-workbench"
    if not workbench_root.is_dir():
        raise ValueError("attack-path-workbench plugin directory is missing")
    workbench_str = str(workbench_root)
    if workbench_str not in sys.path:
        sys.path.insert(0, workbench_str)
    from attackpath import adapters as ap_adapters
    from attackpath import blast_radius as ap_blast_radius
    from attackpath import indicators as ap_indicators
    from attackpath.azure import blast_radius as ap_azure_blast_radius

    return ap_blast_radius, ap_azure_blast_radius, ap_indicators, ap_adapters


def _parse_adapter_export_spec(spec: str | tuple[str, Path | str]) -> tuple[str, Path]:
    if isinstance(spec, tuple):
        kind, path = spec
        return str(kind).strip().lower(), Path(path)
    raw = str(spec).strip()
    if "=" in raw:
        kind, path = raw.split("=", 1)
    elif ":" in raw:
        kind, path = raw.split(":", 1)
    else:
        raise ValueError("--from-adapter-export must use KIND=PATH (e.g. sentinel=results.json)")
    clean_kind = kind.strip().lower()
    clean_path = path.strip()
    if not clean_kind or not clean_path:
        raise ValueError("--from-adapter-export must specify both adapter kind and file path")
    return clean_kind, Path(clean_path)


def _preview_actions_for_decision(
    decision: RoutingDecision,
    *,
    mode: str,
    adapters: tuple[str, ...],
) -> dict[str, tuple[PreviewAction, ...]] | None:
    if decision.primary_profile is None:
        return None
    specialist_id = decision.primary_profile.id
    if mode in {"offline_graph", "offline_azure_manifest"}:
        action = PreviewAction(
            specialist_id=specialist_id,
            action=f"Compute offline identity blast radius and defensive indicators ({mode})",
            destinations=(),
            expected_evidence=("blast_radius_report", "defensive_indicators"),
            noise="none_offline",
        )
    else:
        action = PreviewAction(
            specialist_id=specialist_id,
            action=f"Generate read-only query/collection plan across {', '.join(adapters)} without network egress",
            destinations=(),
            expected_evidence=("collection_plan", "adapter_readiness"),
            noise="none_offline",
        )
    return {specialist_id: (action,)}


def run_attack_path_request(
    query: str,
    *,
    root: Path | None = None,
    identity: str | None = None,
    input_path: Path | str | None = None,
    azure_manifest: Path | str | None = None,
    as_of: str | None = None,
    tenant: str | None = None,
    scope: str | None = None,
    adapters: Sequence[str] | str | None = None,
    platforms: Sequence[str] | str | None = None,
    from_adapter_export: str | tuple[str, Path | str] | None = None,
    workspace_id: str | None = None,
    instance_origin: str | None = None,
    mcp_config_path: Path | str | None = None,
    pseudonymize: bool = False,
    max_depth: int = 8,
    max_hops: int | None = None,
    max_paths: int | None = None,
    registry_path: Path | None = None,
) -> dict[str, Any]:
    """Execute offline blast-radius analysis or return a bounded read-only collection plan."""
    repo_root = _repo_root(root)
    if input_path is not None and azure_manifest is not None:
        raise ValueError("Pass either --input or --azure-manifest, not both.")

    intent, decision = parse_attack_path_request(
        query,
        identity=identity,
        tenant=tenant,
        scope=scope,
        adapters=adapters,
        platforms=platforms,
        registry_path=registry_path,
    )

    ap_blast_radius, ap_azure_blast_radius, ap_indicators, ap_adapters = _load_attackpath_modules(repo_root)
    adapter_registry = ap_adapters.AdapterRegistry(mcp_config_path=mcp_config_path)
    adapter_readiness = adapter_registry.summary()

    if intent.needs_clarification:
        preview = build_execution_preview(decision).to_dict()
        return {
            "schema_version": "cops.attack_path_run/v1",
            "status": "needs_clarification",
            "mode": "clarification",
            "defensive_only": True,
            "network_executed": False,
            "interactive_authorization_required": False,
            "clarification_question": intent.clarification_question,
            "intent": intent.to_dict(),
            "routing": intent.routing,
            "preview": preview,
            "adapter_readiness": adapter_readiness,
            "blast_radius": None,
            "indicators": None,
            "adapter_import": None,
            "indicator_correlation": None,
            "collection_plan": None,
            "next_steps": [
                "Re-run with a concrete identity (or --identity <UPN|objectId>) and optionally --input <graph.json> or --azure-manifest <manifest.json> --as-of <UTC>."
            ],
        }

    assert intent.identity is not None
    effective_scope = intent.scope or intent.tenant or "unspecified-local-scope"
    blast_radius_report: dict[str, Any] | None = None
    indicators_doc: dict[str, Any] | None = None
    adapter_import_doc: dict[str, Any] | None = None
    correlation_doc: dict[str, Any] | None = None

    if azure_manifest is not None:
        if not as_of:
            raise ValueError("--as-of UTC timestamp is required when analyzing --azure-manifest.")
        mode = "offline_azure_manifest"
        blast_radius_report = ap_azure_blast_radius.analyze_manifest_blast_radius(
            azure_manifest,
            as_of,
            intent.identity,
            tenant=intent.tenant,
            max_hops=max_hops,
            max_paths=max_paths,
            pseudonymize=pseudonymize,
        )
        indicators_doc = ap_indicators.derive_indicators(
            blast_radius_report,
            platforms=intent.platforms,
            tenant=intent.tenant,
            workspace_id=workspace_id or "<WORKSPACE_ID>",
        )
    elif input_path is not None:
        mode = "offline_graph"
        blast_radius_report = ap_blast_radius.analyze_blast_radius(
            input_path,
            intent.identity,
            max_depth=max_depth,
        )
        indicators_doc = ap_indicators.derive_indicators(
            blast_radius_report,
            platforms=intent.platforms,
            tenant=intent.tenant,
            workspace_id=workspace_id or "<WORKSPACE_ID>",
        )
    else:
        mode = "collection_plan"

    if from_adapter_export is not None:
        export_kind, export_path = _parse_adapter_export_spec(from_adapter_export)
        adapter_import_doc = ap_adapters.import_adapter_export(
            export_kind,
            export_path,
            scope=effective_scope,
            tenant=intent.tenant,
            as_of=as_of,
        )
        if indicators_doc is not None and (
            isinstance(adapter_import_doc.get("events"), list)
            or isinstance(adapter_import_doc.get("evidence_envelopes"), list)
        ):
            correlation_doc = ap_adapters.correlate_indicators(
                adapter_import_doc,
                indicators_doc,
                identity=intent.identity,
            )

    collection_plan = ap_adapters.plan_collection(
        intent.identity,
        scope=effective_scope,
        tenant=intent.tenant,
        blast_radius=blast_radius_report,
        indicators=indicators_doc,
        adapters=intent.adapters,
        workspace_id=workspace_id,
        instance_origin=instance_origin,
        mcp_config_path=mcp_config_path,
    )

    preview = build_execution_preview(
        decision,
        actions=_preview_actions_for_decision(decision, mode=mode, adapters=intent.adapters),
    ).to_dict()

    if blast_radius_report is not None:
        resolution_status = (blast_radius_report.get("root_identity") or {}).get("resolution_status")
        report_status = blast_radius_report.get("status")
        if report_status == "unresolved_identity" or resolution_status not in {
            "resolved",
            "hypothesis_root",
            "unresolved_in_directory",
        }:
            status = "unresolved_identity"
            next_steps = [
                f"Identity '{intent.identity}' could not be resolved as an identity in the supplied data ({resolution_status or 'unresolved'}); zero paths does not establish an empty blast radius.",
                "Verify the principal ID, UPN, service principal name, or directory coverage in your export and re-run.",
            ]
        else:
            status = "completed"
            next_steps = [
                "Review modeled reachable scopes/resources, choke points, and Conditional Access notes before acting.",
                "Run the read-only Sentinel/Splunk/Azure/Wiz indicator queries inside your authorized environment or pass --from-adapter-export to correlate exported events offline.",
            ]
    else:
        status = "planned"
        next_steps = [
            "No local --input graph or --azure-manifest was provided; a bounded read-only collection plan was generated with zero network calls.",
            "Export read-only snapshots from Wiz MCP, Azure Graph/ARM/ARG, Sentinel, or Splunk and re-run with --input, --azure-manifest, or --from-adapter-export.",
        ]

    return {
        "schema_version": "cops.attack_path_run/v1",
        "status": status,
        "mode": mode,
        "defensive_only": True,
        "network_executed": False,
        "interactive_authorization_required": False,
        "clarification_question": None,
        "intent": intent.to_dict(),
        "routing": intent.routing,
        "preview": preview,
        "adapter_readiness": adapter_readiness,
        "blast_radius": blast_radius_report,
        "indicators": indicators_doc,
        "adapter_import": adapter_import_doc,
        "indicator_correlation": correlation_doc,
        "collection_plan": collection_plan,
        "next_steps": next_steps,
    }


def render_attack_path_text(result: dict[str, Any]) -> str:
    """Render a concise plain-language summary for terminal or analyst consumption."""
    lines: list[str] = [
        f"Status: {result['status']} ({result['mode']})",
        f"Defensive-only: {result['defensive_only']} | Network executed: {result['network_executed']} | RoE gate required: {result['interactive_authorization_required']}",
    ]
    routing_profile = (result.get("routing") or {}).get("primary_profile")
    if isinstance(routing_profile, dict):
        lines.append(
            f"Specialist: {routing_profile.get('id')} (confidence={result['routing'].get('confidence')})"
        )

    if result["status"] == "needs_clarification":
        lines.append(f"Question: {result['clarification_question']}")
    else:
        intent = result.get("intent") or {}
        lines.append(
            f"Identity: {intent.get('identity')} | Adapters: {', '.join(intent.get('adapters', []))} | Platforms: {', '.join(intent.get('platforms', []))}"
        )

    readiness = result.get("adapter_readiness") or {}
    if isinstance(readiness, dict) and readiness:
        adapters_map = readiness.get("adapters") if isinstance(readiness.get("adapters"), dict) else readiness
        states = ", ".join(
            f"{adapter}={info.get('readiness', 'unknown') if isinstance(info, dict) else info}"
            for adapter, info in sorted(adapters_map.items())
        )
        lines.append(f"Adapters: {states}")

    blast = result.get("blast_radius")
    if isinstance(blast, dict):
        summary = blast.get("summary") or {}
        lines.append(
            f"Blast radius ({blast.get('run_id')}): total_paths={summary.get('total_paths', 0)}, choke_points={summary.get('choke_points_count', 0)}"
        )
        by_cls = summary.get("by_classification") or {}
        if by_cls:
            lines.append("Classifications: " + json.dumps(by_cls, sort_keys=True))

    indicators = result.get("indicators")
    if isinstance(indicators, dict):
        ind_list = indicators.get("indicators") or []
        lines.append(f"Defensive indicators derived: {len(ind_list)}")
        for item in ind_list[:5]:
            lines.append(f"  - [{item.get('review_priority')}] {item.get('signal_name')} ({item.get('rule_or_relation')})")

    correlation = result.get("indicator_correlation")
    if isinstance(correlation, dict):
        rec = correlation.get("reconciliation") or {}
        lines.append(f"Telemetry correlation: hits={rec.get('hits', 0)}, unmatched={rec.get('unmatched', 0)}")

    plan = result.get("collection_plan")
    if isinstance(plan, dict):
        lines.append(f"Collection plan: {plan.get('plan_id')} (adapters={', '.join(sorted((plan.get('plans') or {}).keys()))})")

    for step in result.get("next_steps") or []:
        lines.append(f"Next: {step}")

    return "\n".join(lines)

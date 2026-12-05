"""BDD step definitions for principal-rooted blast radius, defensive indicators, NL routing, and adapters."""

from __future__ import annotations

import hashlib
import http.server
import json
import socket
import sys
import threading
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from pytest_bdd import given, parsers, scenarios, then, when

ROOT = Path(__file__).resolve().parents[2]
PLUGIN_DIR = ROOT / "plugins" / "detection-hunting" / "attack-path-workbench"
PLUGIN_TESTS_DIR = PLUGIN_DIR / "tests"
SCHEMAS_DIR = PLUGIN_DIR / "schemas"

for path_entry in (str(ROOT), str(PLUGIN_DIR), str(PLUGIN_TESTS_DIR)):
    if path_entry not in sys.path:
        sys.path.insert(0, path_entry)

from attackpath.adapters import AdapterRegistry, correlate_indicators
from attackpath.azure.blast_radius import analyze_manifest_blast_radius
from attackpath.azure.model import Graph, canonical
from attackpath.blast_radius import analyze_blast_radius
from attackpath.indicators import ANALYSIS_DISCLAIMER, derive_indicators
from azure_fixtures import write_bundle
from cops.connectors.adapters import (
    READ_ONLY_TOOLS,
    SplunkHttpsTransport,
    SplunkSearchAdapter,
    WizMcpAdapter,
    validate_read_only_tool,
)
from cops.evidence import EvidenceError, validate_envelope
from cops.routing.classifier import route_request
from cops.routing.nl_attack_path import run_attack_path_request

scenarios("../../specs/features/attack_path_blast_radius.feature")

NOW = "2026-09-28T12:00:00Z"
AZURE_TENANT = "tenant-a"
SUB = "/subscriptions/sub-a"
RG = f"{SUB}/resourceGroups/rg-prod"
VAULT = f"{RG}/providers/Microsoft.KeyVault/vaults/kv-prod"
VM = f"{RG}/providers/Microsoft.Compute/virtualMachines/vm-build"
UAMI = f"{RG}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/uami-deploy"
ADAPTER_TENANT = "00000000-0000-0000-0000-000000000001"
CANARY_SECRET = "CANARY_SECRET_DO_NOT_LEAK"


def _schema_validator(name: str) -> Draft202012Validator:
    schema = json.loads((SCHEMAS_DIR / name).read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def _write_illustrative_manifest(directory: Path) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    export = {
        "schema_version": "illustrative_canonical/v1",
        "records": [
            {"record_type": "node", "id": "id-ci", "node_type": "identity", "scope": "prod", "observed_at": NOW, "support": "observed"},
            {"record_type": "node", "id": "id-deploy", "node_type": "identity", "scope": "prod", "observed_at": NOW, "support": "observed"},
            {"record_type": "node", "id": "id-shadow", "node_type": "identity", "scope": "prod", "observed_at": NOW, "support": "hypothesis"},
            {"record_type": "node", "id": "vm-api", "node_type": "asset", "scope": "prod", "observed_at": NOW, "support": "observed"},
            {"record_type": "node", "id": "db-cust", "node_type": "data", "scope": "prod", "observed_at": NOW, "support": "observed"},
            {"record_type": "node", "id": "svc-billing", "node_type": "service", "scope": "prod", "observed_at": NOW, "support": "observed"},
            {"record_type": "node", "id": "isolated-host", "node_type": "asset", "scope": "prod", "observed_at": NOW, "support": "observed"},
            {"record_type": "finding", "id": "f-1", "asset_ref": "vm-api", "scope": "prod", "observed_at": NOW, "support": "observed"},
            {
                "record_type": "edge",
                "id": "e-delegate",
                "from": "id-ci",
                "to": "id-deploy",
                "relation": "delegates_to",
                "preconditions": ["identity_root"],
                "postcondition": "delegated_access",
                "scope": "prod",
                "observed_at": NOW,
                "support": "observed",
            },
            {
                "record_type": "edge",
                "id": "e-act-vm",
                "from": "id-deploy",
                "to": "vm-api",
                "relation": "permission_to_act",
                "preconditions": ["delegated_access"],
                "postcondition": "control",
                "scope": "prod",
                "observed_at": NOW,
                "support": "observed",
            },
            {
                "record_type": "edge",
                "id": "e-data-db",
                "from": "id-deploy",
                "to": "db-cust",
                "relation": "accesses_data",
                "preconditions": ["delegated_access"],
                "postcondition": "read",
                "scope": "prod",
                "observed_at": NOW,
                "support": "observed",
            },
            {
                "record_type": "edge",
                "id": "e-svc-dep",
                "from": "svc-billing",
                "to": "vm-api",
                "relation": "service_depends_on",
                "preconditions": [],
                "postcondition": "none",
                "scope": "prod",
                "observed_at": NOW,
                "support": "observed",
            },
            {
                "record_type": "edge",
                "id": "e-cond-imp",
                "from": "id-ci",
                "to": "id-deploy",
                "relation": "can_impersonate",
                "preconditions": ["network_reachability"],
                "postcondition": "impersonate",
                "scope": "prod",
                "observed_at": NOW,
                "support": "observed",
            },
            {
                "record_type": "edge",
                "id": "e-hyp-mem",
                "from": "id-ci",
                "to": "id-shadow",
                "relation": "member_of",
                "preconditions": ["identity_root"],
                "postcondition": "group_membership",
                "scope": "prod",
                "observed_at": NOW,
                "support": "hypothesis",
            },
        ],
    }
    export_bytes = canonical(export)
    export_path = directory / "export.json"
    export_path.write_bytes(export_bytes)
    manifest = {
        "schema_version": "attackpath.input/v1",
        "sources": [
            {
                "source_id": "illustrative-graph",
                "kind": "synthetic_export",
                "path": "export.json",
                "sha256": hashlib.sha256(export_bytes).hexdigest(),
                "exported_at": NOW,
                "scope": "prod",
                "profile_id": "illustrative_canonical/v1",
                "coverage": "declared_complete",
                "record_count": len(export["records"]),
            }
        ],
        "context": {
            "crown_jewels": [],
            "scope": "prod",
            "impact_profile_id": None,
        },
    }
    manifest_path = directory / "input.json"
    manifest_path.write_bytes(canonical(manifest))
    return manifest_path


def _build_rich_azure_graph() -> Graph:
    g = Graph(NOW)
    for fam in (
        "deny_assignments",
        "role_assignments",
        "role_definitions",
        "group_members",
        "azure_pim_eligible",
        "azure_pim_active",
        "directory_assignments",
        "directory_definitions",
        "app_role_assignments",
        "conditional_access",
        "owners",
        "resources",
        "users",
        "groups",
        "applications",
        "service_principals",
    ):
        scope_list = (
            [SUB]
            if fam
            in (
                "deny_assignments",
                "role_assignments",
                "role_definitions",
                "azure_pim_eligible",
                "azure_pim_active",
                "resources",
            )
            else ["/"]
        )
        g.cover(fam, AZURE_TENANT, scope_list, True, fam)
    g.scenario = {
        "controlled": [{"tenant": AZURE_TENANT, "id": "user-alice"}],
        "targets": [
            {
                "tenant": AZURE_TENANT,
                "scope": VAULT,
                "action": "Microsoft.KeyVault/vaults/secrets/getSecret/action",
                "plane": "data",
            }
        ],
        "runtime": {VM.lower(): {"vm_agent": True, "network": True, "token_endpoint": True}},
        "owner_credential_rights": [{"tenant": AZURE_TENANT, "principal": "user-alice", "object": "sp-deploy"}],
        "credential_restrictions": [{"tenant": AZURE_TENANT, "object": "sp-deploy", "credential_update_allowed": True}],
    }
    g.add("users", AZURE_TENANT, {"id": "user-alice", "userPrincipalName": "alice@contoso.example", "displayName": "Alice Dev"}, "u-alice")
    g.add("groups", AZURE_TENANT, {"id": "grp-platform", "displayName": "Platform Admins"}, "g-plat")
    g.add("group_members", AZURE_TENANT, {"groupId": "grp-platform", "id": "user-alice"}, "gm-1")
    g.add("applications", AZURE_TENANT, {"id": "app-obj-1", "appId": "app-id-1", "displayName": "DeployApp"}, "app-1")
    g.add(
        "service_principals",
        AZURE_TENANT,
        {
            "id": "sp-deploy",
            "appId": "app-id-1",
            "appOwnerOrganizationId": AZURE_TENANT,
            "displayName": "DeployApp SP",
            "servicePrincipalType": "Application",
        },
        "sp-1",
    )
    g.add(
        "service_principals",
        AZURE_TENANT,
        {
            "id": "sp-graph",
            "appId": "00000003-0000-0000-c000-000000000000",
            "displayName": "Microsoft Graph",
            "servicePrincipalType": "Application",
        },
        "sp-2",
    )
    g.add(
        "service_principals",
        AZURE_TENANT,
        {"id": "sp-vm-mi", "displayName": "vm-build", "servicePrincipalType": "ManagedIdentity"},
        "sp-3",
    )
    g.add("owners", AZURE_TENANT, {"objectId": "sp-deploy", "id": "user-alice"}, "own-1")
    g.add(
        "app_role_assignments",
        AZURE_TENANT,
        {"id": "ara-1", "principalId": "sp-deploy", "resourceId": "sp-graph", "appRoleId": "role-dir-rw"},
        "ara-1",
    )
    rd_vm = f"{SUB}/providers/Microsoft.Authorization/roleDefinitions/rd-vm-contrib"
    rd_kv = f"{SUB}/providers/Microsoft.Authorization/roleDefinitions/rd-kv-secrets"
    rd_own = f"{SUB}/providers/Microsoft.Authorization/roleDefinitions/rd-owner"
    g.add(
        "role_definitions",
        AZURE_TENANT,
        {
            "id": rd_vm,
            "properties": {
                "permissions": [
                    {
                        "actions": [
                            "Microsoft.Compute/virtualMachines/write",
                            "Microsoft.Compute/virtualMachines/extensions/write",
                        ],
                        "notActions": [],
                        "dataActions": [],
                        "notDataActions": [],
                    }
                ],
                "assignableScopes": [SUB],
            },
        },
        "rd-vm",
    )
    g.add(
        "role_definitions",
        AZURE_TENANT,
        {
            "id": rd_kv,
            "properties": {
                "permissions": [
                    {
                        "actions": [],
                        "notActions": [],
                        "dataActions": ["Microsoft.KeyVault/vaults/secrets/getSecret/action"],
                        "notDataActions": [],
                    }
                ],
                "assignableScopes": [SUB],
            },
        },
        "rd-kv",
    )
    g.add(
        "role_definitions",
        AZURE_TENANT,
        {
            "id": rd_own,
            "properties": {
                "permissions": [
                    {
                        "actions": ["Microsoft.Authorization/roleAssignments/write"],
                        "notActions": [],
                        "dataActions": [],
                        "notDataActions": [],
                    }
                ],
                "assignableScopes": [SUB],
            },
        },
        "rd-own",
    )
    g.add(
        "role_assignments",
        AZURE_TENANT,
        {"id": "ra-grp-vm", "properties": {"principalId": "grp-platform", "roleDefinitionId": rd_vm, "scope": RG}},
        "ra-1",
    )
    g.add(
        "role_assignments",
        AZURE_TENANT,
        {"id": "ra-mi-kv", "properties": {"principalId": "sp-vm-mi", "roleDefinitionId": rd_kv, "scope": VAULT}},
        "ra-2",
    )
    g.add(
        "azure_pim_eligible",
        AZURE_TENANT,
        {
            "id": "pim-1",
            "properties": {"principalId": "user-alice", "roleDefinitionId": rd_own, "scope": SUB, "status": "Provisioned"},
        },
        "pim-1",
    )
    g.add(
        "directory_definitions",
        AZURE_TENANT,
        {
            "id": "dir-role-1",
            "displayName": "Cloud Application Administrator",
            "rolePermissions": [{"allowedResourceActions": ["microsoft.directory/applications/credentials/update"]}],
        },
        "dir-def-1",
    )
    g.add(
        "directory_assignments",
        AZURE_TENANT,
        {"id": "dir-1", "principalId": "user-alice", "roleDefinitionId": "dir-role-1", "directoryScopeId": "/"},
        "dir-1",
    )
    g.add(
        "conditional_access",
        AZURE_TENANT,
        {"id": "ca-mfa", "displayName": "Require MFA for Admins", "state": "enabled"},
        "ca-1",
    )
    g.add(
        "resources",
        AZURE_TENANT,
        {
            "id": VM,
            "name": "vm-build",
            "type": "Microsoft.Compute/virtualMachines",
            "identity": {"type": "SystemAssigned", "principalId": "sp-vm-mi"},
            "properties": {},
        },
        "vm-1",
    )
    g.add(
        "resources",
        AZURE_TENANT,
        {
            "id": VAULT,
            "name": "kv-prod",
            "type": "Microsoft.KeyVault/vaults",
            "properties": {"enableRbacAuthorization": True},
        },
        "kv-1",
    )
    g.add(
        "resources",
        AZURE_TENANT,
        {
            "id": UAMI,
            "name": "uami-deploy",
            "type": "Microsoft.ManagedIdentity/userAssignedIdentities",
            "properties": {"principalId": "mi-uami-1"},
        },
        "uami-1",
    )
    return g


def _write_azure_bundle(directory: Path, graph: Graph) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    return write_bundle(directory, graph)


@pytest.fixture
def ctx(tmp_path: Path) -> dict:
    return {"tmp_path": tmp_path}


# Scenario 1: Illustrative graph blast radius
@given(parsers.parse('an illustrative canonical identity graph export rooted at "{identity}"'))
def step_illustrative_manifest(ctx: dict, tmp_path: Path, identity: str):
    ctx["identity"] = identity
    ctx["illustrative_manifest"] = _write_illustrative_manifest(tmp_path / "illustrative")


@when(parsers.parse('I run principal-rooted blast radius analysis for "{identity}"'))
def step_run_illustrative_blast_radius(ctx: dict, identity: str):
    ctx["blast_radius"] = analyze_blast_radius(ctx["illustrative_manifest"], identity)


@then("the blast radius report conforms to the blast-radius-v1 schema")
def step_validate_blast_radius_schema(ctx: dict):
    _schema_validator("blast-radius-v1.schema.json").validate(ctx["blast_radius"])


@then(parsers.parse('reachable resources include "{res_a}", "{res_b}", and dependent "{res_c}" while unlinked "{excluded}" is excluded'))
def step_check_illustrative_reachable_resources(ctx: dict, res_a: str, res_b: str, res_c: str, excluded: str):
    modelled = ctx["blast_radius"]["reachability"]["modelled_reachable"]
    resource_ids = {r["id"] for r in modelled["resources"]}
    data_ids = {d["resource_id"] for d in modelled["data_planes"]}
    assert {res_a, res_c}.issubset(resource_ids)
    assert res_b in data_ids
    assert excluded not in (resource_ids | data_ids)
    all_downstream = {
        d["id"]
        for bucket in ctx["blast_radius"]["reachability"].values()
        for d in bucket["downstream_identities"]
    }
    assert "id-deploy" in all_downstream


@then("conditional or hypothesis edges stay separated from observed modelled paths")
def step_check_conditional_and_hypothesis_separation(ctx: dict):
    reachability = ctx["blast_radius"]["reachability"]
    modelled_ids = {d["id"] for d in reachability["modelled_reachable"]["downstream_identities"]}
    unknown_ids = {d["id"] for d in reachability["unknown"]["downstream_identities"]}
    assert "id-shadow" in unknown_ids
    assert "id-shadow" not in modelled_ids
    categories = {p["classification"] for p in ctx["blast_radius"]["paths"]}
    assert "modelled_reachable" in categories
    assert "conditional" in categories
    assert "unknown" in categories


@then("multi-path choke points are ranked with owner validation required")
def step_check_choke_points(ctx: dict):
    choke_points = ctx["blast_radius"]["choke_points"]
    assert len(choke_points) > 0
    assert any(cp["object_id"] == "id-deploy" for cp in choke_points)
    assert all(cp["owner_validation_required"] is True for cp in choke_points)


# Scenario 2: Azure entitlement blast radius
@given(
    parsers.parse(
        'a canonical Azure entitlement manifest containing user "{upn}", group RBAC, VM managed identity, app role assignments, and PIM eligibility'
    )
)
def step_azure_manifest(ctx: dict, tmp_path: Path, upn: str):
    ctx["azure_upn"] = upn
    ctx["azure_manifest"] = _write_azure_bundle(tmp_path / "azure_bundle", _build_rich_azure_graph())


@when(parsers.parse('I analyze Azure manifest blast radius for "{upn}"'))
def step_analyze_azure_blast_radius(ctx: dict, upn: str):
    ctx["blast_radius"] = analyze_manifest_blast_radius(ctx["azure_manifest"], NOW, upn)


@then("modelled reachable data planes include the production Key Vault secret target")
def step_check_kv_reachable(ctx: dict):
    mod_data = ctx["blast_radius"]["reachability"]["modelled_reachable"]["data_planes"]
    assert any(d["resource_id"].lower() == VAULT.lower() for d in mod_data)


@then("modelled reachable permissions include API app role assignments and directory permissions")
def step_check_api_and_directory_perms(ctx: dict):
    mod_perms = {(p["plane"], p["action"]) for p in ctx["blast_radius"]["reachability"]["modelled_reachable"]["permissions"]}
    assert ("api", "appRole:role-dir-rw") in mod_perms
    assert ("directory", "microsoft.directory/applications/credentials/update") in mod_perms


@then("PIM-eligible subscription ownership remains in latent reachability")
def step_check_pim_latent(ctx: dict):
    latent_scopes = {s["scope"] for s in ctx["blast_radius"]["reachability"]["latent"]["scopes"]}
    modelled_scopes = {s["scope"] for s in ctx["blast_radius"]["reachability"]["modelled_reachable"]["scopes"]}
    assert SUB in latent_scopes
    assert SUB not in modelled_scopes


@then("Conditional Access is surfaced as context_only_not_evaluated with path uncertainty")
def step_check_conditional_access_uncertainty(ctx: dict):
    ca_ctx = ctx["blast_radius"]["conditional_access_context"]
    assert ca_ctx["evaluated"] is False
    assert ca_ctx["status"] == "context_only_not_evaluated"
    assert any("conditional_access_not_evaluated" in p["uncertainty"] for p in ctx["blast_radius"]["paths"])


# Scenario 3: Defensive potential indicators
@given(parsers.parse('the Azure blast radius report for "{upn}"'))
def step_given_azure_blast_radius_for_indicators(ctx: dict, tmp_path: Path, upn: str):
    manifest = _write_azure_bundle(tmp_path / "azure_ind", _build_rich_azure_graph())
    ctx["azure_blast_radius"] = analyze_manifest_blast_radius(manifest, NOW, upn)


@when("I derive defensive potential indicators across Sentinel, Splunk, Azure, and Wiz")
def step_derive_indicators(ctx: dict):
    ctx["indicators"] = derive_indicators(ctx["azure_blast_radius"])


@then("the indicators document conforms to the indicators-v1 schema")
def step_validate_indicators_schema(ctx: dict):
    _schema_validator("indicators-v1.schema.json").validate(ctx["indicators"])


@then("the document carries a defensive potential-indicator disclaimer without compromise claims")
def step_check_indicator_disclaimer(ctx: dict):
    disclaimer = ctx["indicators"]["analysis_disclaimer"]
    assert disclaimer == ANALYSIS_DISCLAIMER
    lower = disclaimer.lower()
    assert "defensive" in lower
    assert "never proof of compromise" in lower


@then(
    "each indicator includes bounded Sentinel KQL, bounded Splunk SPL, Azure read-only query intent, and Wiz blocked_pending_docs status"
)
def step_check_indicator_platform_queries(ctx: dict):
    indicators = ctx["indicators"]["indicators"]
    assert len(indicators) > 0
    for ind in indicators:
        queries = ind["queries"]
        assert queries["sentinel"]["language"] == "KQL"
        assert queries["sentinel"]["status"] == "ready_offline_template"
        assert "| take 100" in queries["sentinel"]["query"]
        assert queries["splunk"]["language"] == "SPL"
        assert queries["splunk"]["status"] == "ready_offline_template"
        assert "| head 100" in queries["splunk"]["query"]
        assert queries["azure"]["language"] == "AzureMonitor_ReadOnly"
        assert queries["azure"]["status"] == "ready_offline_template"
        assert queries["azure"]["surface"]
        assert queries["wiz"]["language"] == "wiz_query_intent"
        assert queries["wiz"]["status"] == "blocked_pending_docs"
        assert "query" not in queries["wiz"]
        assert isinstance(queries["wiz"]["intent"], dict)


@then("each indicator documents benign confounders and coverage caveats")
def step_check_indicator_confounders_and_caveats(ctx: dict):
    for ind in ctx["indicators"]["indicators"]:
        assert len(ind["benign_confounders"]) >= 1
        assert len(ind["coverage_caveats"]) >= 1


# Scenario 4: Plain-language routing & CLI workflow
@when(parsers.parse('I route the plain-language request "{prompt}"'))
def step_route_plain_language(ctx: dict, prompt: str):
    ctx["routing_decision"] = route_request(prompt)


@then(parsers.parse('the routing decision selects "{specialist_id}" without interactive authorization gating'))
def step_check_routing_decision(ctx: dict, specialist_id: str):
    decision = ctx["routing_decision"]
    assert decision.primary_profile is not None
    assert decision.primary_profile.id == specialist_id
    assert decision.interactive_authorization_required is False
    assert decision.confidence >= 0.65


@when(parsers.parse('I run the plain-language attack-path workflow for identity "{identity}" against the illustrative export'))
def step_run_nl_with_illustrative_export(ctx: dict, tmp_path: Path, identity: str):
    manifest = _write_illustrative_manifest(tmp_path / "nl_illustrative")
    ctx["nl_completed"] = run_attack_path_request(
        f"Check blast radius and Sentinel indicators for {identity}",
        root=ROOT,
        identity=identity,
        input_path=manifest,
    )


@then("the workflow completes offline with defensive_only enabled and both blast radius and indicators attached")
def step_check_nl_completed(ctx: dict):
    res = ctx["nl_completed"]
    assert res["schema_version"] == "cops.attack_path_run/v1"
    assert res["status"] == "completed"
    assert res["defensive_only"] is True
    assert res["network_executed"] is False
    assert res["interactive_authorization_required"] is False
    assert res["blast_radius"]["schema_version"] == "attackpath.blast_radius/v1"
    assert res["indicators"]["schema_version"] == "attackpath.indicators/v1"


@when("I run the plain-language attack-path workflow without an identity")
def step_run_nl_missing_identity(ctx: dict):
    ctx["nl_clarify"] = run_attack_path_request(
        "What is our identity blast radius and what Sentinel queries should we check?",
        root=ROOT,
    )


@then(parsers.parse('the workflow returns status "{expected_status}" instead of guessing an identity'))
def step_check_nl_clarification(ctx: dict, expected_status: str):
    res = ctx["nl_clarify"]
    assert res["status"] == expected_status
    assert res["mode"] == "clarification"
    assert res["network_executed"] is False
    assert res["intent"]["identity"] is None
    assert res["intent"]["needs_clarification"] is True
    assert res["clarification_question"]


@when(parsers.parse('I run the plain-language attack-path workflow for identity "{identity}" without local exports'))
def step_run_nl_planned(ctx: dict, identity: str):
    ctx["nl_planned"] = run_attack_path_request(
        f"Show blast radius and Splunk/Sentinel/Wiz collection plan for {identity}",
        root=ROOT,
        identity=identity,
        tenant=ADAPTER_TENANT,
        scope="prod",
    )


@then("the workflow returns status \"planned\" with a bounded collection plan and zero network calls")
def step_check_nl_planned(ctx: dict):
    res = ctx["nl_planned"]
    assert res["status"] == "planned"
    assert res["network_executed"] is False
    assert res["defensive_only"] is True
    assert "collection_plan" in res
    assert res["collection_plan"]["schema_version"] == "attackpath.collection_plan/v1"


# Scenario 5: Optional read-only adapters, Wiz MCP loopback, correlation, and SSRF protection
@given("a default attack-path adapter registry with no live configuration")
def step_default_adapter_registry(ctx: dict, tmp_path: Path):
    registry = AdapterRegistry(mcp_config_path=tmp_path / "missing-mcp.json")
    ctx["registry_summary"] = registry.summary()


@then("offline_export is ready, azure is plan_only, and remote adapters are optional_unconfigured with zero network calls")
def step_check_registry_defaults(ctx: dict):
    summary = ctx["registry_summary"]
    assert summary["schema_version"] == "attackpath.adapter_registry/v1"
    assert summary["offline_default_safe"] is True
    assert summary["network_calls_executed"] is False
    adapters = summary["adapters"]
    assert adapters["offline_export"]["readiness"] == "ready"
    assert adapters["azure"]["readiness"] == "plan_only"
    for name in ("wiz_mcp", "sentinel", "splunk"):
        assert adapters[name]["readiness"] == "optional_unconfigured"


@when("a Wiz MCP config uses a hardcoded bearer token or requests a mutating tool")
def step_wiz_mcp_fail_closed(ctx: dict, tmp_path: Path):
    bad_cfg = tmp_path / "bad-mcp.json"
    bad_cfg.write_text(
        json.dumps(
            {
                "$schema": "https://agent-plugins.org/schemas/1.0.0/mcp.schema.json",
                "mcpServers": {
                    "wiz-mcp": {
                        "type": "streamable-http",
                        "url": "https://api.wiz.io.example/mcp",
                        "headers": {"Authorization": "Bearer raw-hardcoded-token-123"},
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    ctx["wiz_bad_status"] = WizMcpAdapter(mcp_config_path=bad_cfg).status()
    mutating_error = None
    try:
        validate_read_only_tool("wiz_create_issue")
    except EvidenceError as exc:
        mutating_error = str(exc)
    ctx["wiz_mutating_error"] = mutating_error


@then("the Wiz MCP adapter fails closed with raw_secret_forbidden and tool_not_allowed")
def step_check_wiz_mcp_failures(ctx: dict):
    assert ctx["wiz_bad_status"]["status"] == "unavailable"
    assert ctx["wiz_bad_status"]["error_code"] == "raw_secret_forbidden"
    assert "wiz_create_issue" not in READ_ONLY_TOOLS
    assert ctx["wiz_mutating_error"] is not None
    assert "tool_not_allowed" in ctx["wiz_mutating_error"]


@when("Wiz MCP queries a loopback mock server with tenant isolation and bearer token environment indirection")
def step_wiz_mcp_loopback_and_correlate(ctx: dict, tmp_path: Path):
    manifest = _write_azure_bundle(tmp_path / "corr_azure", _build_rich_azure_graph())
    br = analyze_manifest_blast_radius(manifest, NOW, "alice@contoso.example")
    ctx["corr_indicators"] = derive_indicators(br)

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(length).decode("utf-8"))
            assert req["method"] == "tools/call"
            assert req["params"]["name"] == "wiz_list_issues"
            resp = {
                "jsonrpc": "2.0",
                "id": req["id"],
                "result": {
                    "structuredContent": {
                        "items": [
                            {
                                "id": "issue-1",
                                "tenantId": ADAPTER_TENANT,
                                "updatedAt": "2026-09-28T03:00:00Z",
                                "UserPrincipalName": "alice@contoso.example",
                                "OperationName": "Add service principal credentials",
                                "severity": "HIGH",
                            },
                            {
                                "id": "issue-cross-tenant",
                                "tenantId": "00000000-0000-0000-0000-000000000099",
                                "updatedAt": "2026-09-28T03:00:00Z",
                            },
                            {"missing_id": True},
                        ]
                    }
                },
            }
            body = json.dumps(resp).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            del format, args

    server = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        cfg_file = tmp_path / "mcp.json"
        cfg_file.write_text(
            json.dumps(
                {
                    "$schema": "https://agent-plugins.org/schemas/1.0.0/mcp.schema.json",
                    "mcpServers": {
                        "wiz-mcp": {
                            "type": "streamable-http",
                            "url": f"http://127.0.0.1:{port}/mcp",
                            "headers": {"Authorization": "Bearer ${WIZ_MCP_TEST_TOKEN}"},
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        adapter = WizMcpAdapter(
            mcp_config_path=cfg_file,
            env_source={"WIZ_MCP_TEST_TOKEN": CANARY_SECRET},
        )
        normalized = adapter.call_tool(
            "wiz_list_issues",
            {"principal": "alice@contoso.example"},
            tenant=ADAPTER_TENANT,
            scope=["cloud-prod"],
        )
        ctx["wiz_normalized"] = normalized
        ctx["corr_result"] = correlate_indicators(
            {"evidence_envelopes": normalized["envelopes"]},
            ctx["corr_indicators"],
            identity="alice@contoso.example",
        )
    finally:
        server.shutdown()
        server.server_close()


@then(
    "accepted records validate as evidence envelopes, cross-tenant records are quarantined, secrets stay redacted, and events correlate to indicators"
)
def step_check_wiz_loopback_and_correlation(ctx: dict):
    normalized = ctx["wiz_normalized"]
    assert normalized["reconciliation"] == {"raw": 3, "accepted": 1, "quarantined": 2, "rejected": 0}
    assert len(normalized["envelopes"]) == 1
    validate_envelope(normalized["envelopes"][0])
    assert CANARY_SECRET not in json.dumps(normalized)

    corr = ctx["corr_result"]
    assert corr["schema_version"] == "attackpath.indicator_correlation/v1"
    assert corr["reconciliation"]["hits"] >= 1
    assert corr["coverage"]["indicators_matched"] >= 1


@when("Splunk HTTPS transport resolves a host to link-local metadata IP 169.254.169.254")
def step_splunk_ssrf_check(ctx: dict, monkeypatch: pytest.MonkeyPatch):
    def fake_socket(*args, **kwargs):
        raise AssertionError("socket should not be opened for non-global DNS target")

    monkeypatch.setattr(socket, "socket", fake_socket)
    adapter = SplunkSearchAdapter(ADAPTER_TENANT, "splunk.example.com:8089", search_id="job-123")
    req = adapter.request()
    transport = SplunkHttpsTransport(
        adapter.origin,
        adapter.path,
        adapter.method,
        resolver=lambda host, port, type=None: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))],
    )
    ssrf_error = None
    try:
        transport.send(req, {"Authorization": f"Bearer {CANARY_SECRET}"}, timeout=1.0, max_bytes=4096)
    except EvidenceError as exc:
        ssrf_error = str(exc)
    ctx["splunk_ssrf_error"] = ssrf_error


@then("transport raises unsafe_destination before opening any socket")
def step_check_splunk_ssrf_error(ctx: dict):
    assert ctx["splunk_ssrf_error"] is not None
    assert "unsafe_destination" in ctx["splunk_ssrf_error"]

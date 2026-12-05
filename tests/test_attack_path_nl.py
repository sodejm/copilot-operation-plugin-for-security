"""Tests for plain-language defensive attack-path routing, CLI, and offline orchestration."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from cops.cli import main as cops_main
from cops.routing import parse_attack_path_request, route_request, run_attack_path_request

WORKBENCH_ROOT = Path(__file__).resolve().parents[1] / "plugins" / "detection-hunting" / "attack-path-workbench"


def _write_illustrative_identity_graph(root: Path, identity: str = "id-svc-deploy") -> Path:
    export_doc = {
        "schema_version": "illustrative_canonical/v1",
        "records": [
            {
                "record_type": "node",
                "id": identity,
                "node_type": "identity",
                "scope": "SUB-PROD",
                "observed_at": "2026-09-28T00:00:00Z",
                "support": "observed",
            },
            {
                "record_type": "node",
                "id": "vault-prod-secrets",
                "node_type": "asset",
                "scope": "SUB-PROD",
                "observed_at": "2026-09-28T00:00:00Z",
                "support": "observed",
            },
            {
                "record_type": "edge",
                "id": "EDGE-RBAC-1",
                "from": identity,
                "to": "vault-prod-secrets",
                "relation": "permission_to_act",
                "preconditions": ["identity_root"],
                "postcondition": "read",
                "scope": "SUB-PROD",
                "observed_at": "2026-09-28T00:00:00Z",
                "support": "observed",
            },
        ],
    }
    export_bytes = (json.dumps(export_doc, sort_keys=True) + "\n").encode("utf-8")
    export_path = root / "export.json"
    export_path.write_bytes(export_bytes)

    input_doc = {
        "schema_version": "attackpath.input/v1",
        "sources": [
            {
                "source_id": "SYNTH-ID-1",
                "kind": "synthetic_export",
                "path": "export.json",
                "sha256": hashlib.sha256(export_bytes).hexdigest(),
                "exported_at": "2026-09-28T01:00:00Z",
                "scope": "SUB-PROD",
                "profile_id": "illustrative_canonical/v1",
                "coverage": "declared_complete",
                "record_count": 3,
            }
        ],
        "context": {
            "crown_jewels": [
                {
                    "asset_ref": "vault-prod-secrets",
                    "name": "vault-prod-secrets",
                    "business_service": None,
                    "priority": None,
                    "cia_objectives": None,
                }
            ],
            "scope": "SUB-PROD",
            "impact_profile_id": None,
        },
    }
    input_path = root / "input.json"
    input_path.write_text(json.dumps(input_doc, indent=2) + "\n", encoding="utf-8")
    return input_path


@pytest.mark.parametrize(
    "query",
    [
        "What is the blast radius of svc-deploy@contoso.com?",
        "Determine identity blast radius and indicators to look for in Sentinel and Splunk",
        "Use Wiz MCP to analyze attack paths for this Azure identity",
        "Run attack path analysis on this Entra service principal",
        "Trace how this compromised identity can reach production data and what indicators to hunt for",
        "What can svc-deploy@contoso.com reach and what indicators should we look for?",
    ],
)
def test_defensive_attack_path_queries_route_without_offensive_roe(query: str) -> None:
    decision = route_request(query)

    assert decision.status == "routed"
    assert decision.primary_profile is not None
    assert decision.primary_profile.id == "cops-threat-hunter"
    assert decision.confidence >= 0.65
    assert decision.interactive_authorization_required is False
    assert decision.triad_plan is None


def test_parse_attack_path_request_extracts_identities_adapters_and_clarifies_safely() -> None:
    intent, _ = parse_attack_path_request(
        "Use Wiz MCP and Sentinel to check blast radius of svc-deploy@contoso.com in tenant contoso.onmicrosoft.com"
    )
    assert intent.identity == "svc-deploy@contoso.com"
    assert intent.tenant == "contoso.onmicrosoft.com"
    assert intent.adapters == ("wiz_mcp", "sentinel")
    assert intent.platforms == ("wiz", "sentinel")
    assert intent.needs_clarification is False
    assert intent.clarification_question is None

    uuid_intent, _ = parse_attack_path_request(
        "Determine blast radius in tenant 11111111-1111-1111-1111-111111111111 "
        "for principal 22222222-2222-2222-2222-222222222222 across Splunk"
    )
    assert uuid_intent.identity == "22222222-2222-2222-2222-222222222222"
    assert uuid_intent.adapters == ("splunk",)
    assert uuid_intent.needs_clarification is False

    named_intent, _ = parse_attack_path_request("Analyze attack paths for service principal sp-github-oidc")
    assert named_intent.identity == "sp-github-oidc"
    assert named_intent.needs_clarification is False

    for ambiguous_query in (
        "Run attack path analysis on this Entra service principal",
        "Determine identity blast radius and indicators to look for in Sentinel and Splunk",
        "What is the service principal blast radius in Azure?",
        "Analyze identity exposure and indicators for compromised user",
        "Trace how this compromised identity can reach production data and what indicators to hunt for",
    ):
        ambiguous_intent, _ = parse_attack_path_request(ambiguous_query)
        assert ambiguous_intent.identity is None
        assert ambiguous_intent.needs_clarification is True
        assert ambiguous_intent.clarification_question is not None
        assert "explicit_scoped_execution_authorization" not in ambiguous_intent.clarification_question
        assert "read_supplied_artifacts" not in ambiguous_intent.clarification_question


def test_run_attack_path_plan_only_and_mcp_readiness(tmp_path: Path) -> None:
    mcp_cfg = tmp_path / "mcp.json"
    mcp_cfg.write_text(
        json.dumps(
            {
                "$schema": "https://agent-plugins.org/schemas/1.0.0/mcp.schema.json",
                "mcpServers": {
                    "wiz-mcp": {
                        "type": "streamable-http",
                        "url": "https://api.wiz.io.example/mcp",
                        "headers": {"Authorization": "Bearer ${WIZ_MCP_TOKEN}"},
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    planned = run_attack_path_request(
        "Use Wiz MCP and Splunk to trace blast radius of svc-deploy@contoso.com",
        mcp_config_path=mcp_cfg,
    )
    assert planned["schema_version"] == "cops.attack_path_run/v1"
    assert planned["status"] == "planned"
    assert planned["mode"] == "collection_plan"
    assert planned["defensive_only"] is True
    assert planned["network_executed"] is False
    assert planned["interactive_authorization_required"] is False
    assert planned["blast_radius"] is None
    assert planned["adapter_readiness"]["adapters"]["wiz_mcp"]["readiness"] == "configured"
    assert planned["adapter_readiness"]["adapters"]["wiz_mcp"]["live_integration"] == "unverified"
    assert set(planned["collection_plan"]["plans"]) == {"wiz_mcp", "splunk"}


def test_run_attack_path_offline_graph_and_adapter_correlation(tmp_path: Path) -> None:
    input_path = _write_illustrative_identity_graph(tmp_path, "id-svc-deploy")
    sentinel_path = tmp_path / "sentinel.json"
    sentinel_path.write_text(
        json.dumps(
            {
                "tables": [
                    {
                        "name": "AuditLogs",
                        "columns": [
                            {"name": "TimeGenerated", "type": "datetime"},
                            {"name": "TenantId", "type": "string"},
                            {"name": "OperationName", "type": "string"},
                            {"name": "UserPrincipalName", "type": "string"},
                            {"name": "ResourceId", "type": "string"},
                        ],
                        "rows": [
                            [
                                "2026-09-28T02:00:00Z",
                                "SUB-PROD",
                                "permission_to_act",
                                "id-svc-deploy",
                                "vault-prod-secrets",
                            ]
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    result = run_attack_path_request(
        "What is the blast radius of service principal id-svc-deploy and what indicators should I check in Sentinel and Splunk?",
        input_path=input_path,
        scope="SUB-PROD",
        tenant="SUB-PROD",
        from_adapter_export=("sentinel", sentinel_path),
    )

    assert result["status"] == "completed"
    assert result["mode"] == "offline_graph"
    assert result["network_executed"] is False
    assert result["blast_radius"]["schema_version"] == "attackpath.blast_radius/v1"
    assert result["blast_radius"]["summary"]["total_paths"] >= 1
    assert result["indicators"]["schema_version"] == "attackpath.indicators/v1"
    assert len(result["indicators"]["indicators"]) >= 1
    assert result["adapter_import"]["schema_version"] == "attackpath.imported_evidence/v1"
    assert result["indicator_correlation"]["schema_version"] == "attackpath.indicator_correlation/v1"
    assert "sentinel" in result["collection_plan"]["plans"]
    assert "splunk" in result["collection_plan"]["plans"]


def test_run_attack_path_offline_azure_manifest(tmp_path: Path) -> None:
    if str(WORKBENCH_ROOT) not in sys.path:
        sys.path.insert(0, str(WORKBENCH_ROOT))
    from attackpath.azure.model import Graph
    from tests.azure_fixtures import NOW, S, write_bundle

    tenant_id = "tenant-contoso"
    user_id = "user-svc-deploy"
    vault_id = f"{S}/resourceGroups/rg-prod/providers/Microsoft.KeyVault/vaults/kv-prod"
    role_def_id = f"{S}/providers/Microsoft.Authorization/roleDefinitions/b24988ac-6180-42a0-ab88-20f7382dd24c"
    graph = Graph(NOW)
    graph.scenario = {
        "controlled": [{"tenant": tenant_id, "id": user_id}],
        "targets": [{"tenant": tenant_id, "scope": S, "action": "Microsoft.KeyVault/vaults/secrets/read", "plane": "data"}],
    }
    graph.add(
        "users",
        tenant_id,
        {"id": user_id, "userPrincipalName": "svc-deploy@contoso.com", "displayName": "Deploy Principal"},
        "ev-user-1",
    )
    graph.add(
        "resources",
        tenant_id,
        {"id": vault_id, "type": "Microsoft.KeyVault/vaults", "name": "kv-prod"},
        "ev-res-1",
    )
    graph.add(
        "role_definitions",
        tenant_id,
        {
            "id": role_def_id,
            "properties": {
                "roleName": "Contributor",
                "permissions": [{"dataActions": ["Microsoft.KeyVault/vaults/secrets/read"], "notDataActions": []}],
            },
        },
        "ev-rd-1",
    )
    graph.add(
        "role_assignments",
        tenant_id,
        {
            "id": f"{S}/providers/Microsoft.Authorization/roleAssignments/ra-1",
            "properties": {
                "principalId": user_id,
                "principalType": "User",
                "roleDefinitionId": role_def_id,
                "scope": vault_id,
            },
        },
        "ev-ra-1",
    )
    manifest_path = write_bundle(tmp_path, graph)

    result = run_attack_path_request(
        "Analyze blast radius and indicators in Sentinel and Azure for user-svc-deploy",
        azure_manifest=manifest_path,
        as_of=NOW,
        tenant=tenant_id,
        scope=S,
        identity=user_id,
    )
    assert result["status"] == "completed"
    assert result["mode"] == "offline_azure_manifest"
    assert result["blast_radius"]["schema_version"] == "attackpath.blast_radius/v1"
    assert result["blast_radius"]["summary"]["total_paths"] >= 1
    assert result["indicators"]["schema_version"] == "attackpath.indicators/v1"
    assert any("sentinel" in item["queries"] for item in result["indicators"]["indicators"])


def test_cli_attack_path_clarification_json_and_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code = cops_main(["attack-path", "Run attack path analysis on this Entra service principal"])
    captured = capsys.readouterr()
    assert code == 0
    assert "needs_clarification" in captured.out
    assert "Question:" in captured.out
    assert "explicit_scoped_execution_authorization" not in captured.out

    input_path = _write_illustrative_identity_graph(tmp_path, "id-svc-deploy")
    out_file = tmp_path / "out" / "blast.json"
    code = cops_main(
        [
            "attack-path",
            "What is the blast radius of service principal id-svc-deploy?",
            "--input",
            str(input_path),
            "--output",
            str(out_file),
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    payload = json.loads(captured.out)
    assert payload["status"] == "completed"
    assert payload["network_executed"] is False
    assert out_file.is_file()
    assert json.loads(out_file.read_text(encoding="utf-8"))["blast_radius"]["run_id"] == payload["blast_radius"]["run_id"]

    # Missing --as-of with --azure-manifest returns clean CLI error code 2.
    fake_manifest = tmp_path / "manifest.json"
    fake_manifest.write_text("{}", encoding="utf-8")
    code = cops_main(["attack-path", "Check svc-deploy@contoso.com", "--azure-manifest", str(fake_manifest)])
    captured = capsys.readouterr()
    assert code == 2
    assert "--as-of" in captured.err


def test_cops_cli_starts_without_site_packages_with_attack_path_registered() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    proc = subprocess.run(
        [sys.executable, "-S", "-m", "cops", "attack-path", "--help"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert "blast-radius" in proc.stdout.lower()


def test_unresolved_identity_never_reports_completed(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    input_path = _write_illustrative_identity_graph(tmp_path, "id-svc-deploy")
    for missing_or_non_identity in ("ghost@contoso.com", "vault-prod-secrets"):
        result = run_attack_path_request(
            f"What is the blast radius of {missing_or_non_identity}?",
            input_path=input_path,
            identity=missing_or_non_identity,
        )
        assert result["status"] == "unresolved_identity"
        assert result["network_executed"] is False
        assert any("zero paths does not establish an empty blast radius" in step for step in result["next_steps"])

    code = cops_main(
        [
            "attack-path",
            "What is the blast radius of ghost@contoso.com?",
            "--input",
            str(input_path),
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert "Status: unresolved_identity (offline_graph)" in captured.out
    assert "Status: completed" not in captured.out

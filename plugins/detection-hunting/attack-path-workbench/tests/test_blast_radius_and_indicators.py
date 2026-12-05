"""Tests for principal-rooted identity blast radius, defensive indicators, schemas, and CLI."""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator

from attackpath.azure.blast_radius import analyze_manifest_blast_radius
from attackpath.azure.model import Graph, canonical
from attackpath.blast_radius import analyze_blast_radius, blast_radius_markdown
from attackpath.core import analyze as analyze_illustrative
from attackpath.indicators import ANALYSIS_DISCLAIMER, derive_indicators, indicators_markdown
from azure_fixtures import write_bundle

PLUGIN = Path(__file__).resolve().parents[1]
SCHEMAS = PLUGIN / "schemas"
NOW = "2026-09-28T12:00:00Z"
TENANT = "tenant-a"
SUB = "/subscriptions/sub-a"
RG = f"{SUB}/resourceGroups/rg-prod"
VAULT = f"{RG}/providers/Microsoft.KeyVault/vaults/kv-prod"
VM = f"{RG}/providers/Microsoft.Compute/virtualMachines/vm-build"
UAMI = f"{RG}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/uami-deploy"


def run_cli(*args):
    env = dict(os.environ, PYTHONPATH="", PYTHONNOUSERSITE="1", PYTHONDONTWRITEBYTECODE="1")
    return subprocess.run(
        [sys.executable, str(PLUGIN / "scripts/attackpath.py"), *map(str, args)],
        env=env,
        cwd=PLUGIN / "scripts",
        capture_output=True,
        text=True,
        timeout=30,
    )


def _schema_validator(name: str) -> Draft202012Validator:
    schema = json.loads((SCHEMAS / name).read_text("utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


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
        scope_list = [SUB] if fam in ("deny_assignments", "role_assignments", "role_definitions", "azure_pim_eligible", "azure_pim_active", "resources") else ["/"]
        g.cover(fam, TENANT, scope_list, True, fam)
    g.scenario = {
        "controlled": [{"tenant": TENANT, "id": "user-alice"}],
        "targets": [{"tenant": TENANT, "scope": VAULT, "action": "Microsoft.KeyVault/vaults/secrets/getSecret/action", "plane": "data"}],
        "runtime": {VM.lower(): {"vm_agent": True, "network": True, "token_endpoint": True}},
        "owner_credential_rights": [{"tenant": TENANT, "principal": "user-alice", "object": "sp-deploy"}],
        "credential_restrictions": [{"tenant": TENANT, "object": "sp-deploy", "credential_update_allowed": True}],
    }
    g.add("users", TENANT, {"id": "user-alice", "userPrincipalName": "alice@contoso.example", "displayName": "Alice Dev"}, "u-alice")
    g.add("users", TENANT, {"id": "user-bob", "userPrincipalName": "bob@contoso.example", "displayName": "Bob Ops"}, "u-bob")
    g.add("groups", TENANT, {"id": "grp-platform", "displayName": "Platform Admins"}, "g-plat")
    g.add("group_members", TENANT, {"groupId": "grp-platform", "id": "user-alice"}, "gm-1")
    g.add("applications", TENANT, {"id": "app-obj-1", "appId": "app-id-1", "displayName": "DeployApp"}, "app-1")
    g.add(
        "service_principals",
        TENANT,
        {
            "id": "sp-deploy",
            "appId": "app-id-1",
            "appOwnerOrganizationId": TENANT,
            "displayName": "DeployApp SP",
            "servicePrincipalType": "Application",
        },
        "sp-1",
    )
    g.add(
        "service_principals",
        TENANT,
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
        TENANT,
        {"id": "sp-vm-mi", "displayName": "vm-build", "servicePrincipalType": "ManagedIdentity"},
        "sp-3",
    )
    g.add("owners", TENANT, {"objectId": "sp-deploy", "id": "user-alice"}, "own-1")
    g.add(
        "app_role_assignments",
        TENANT,
        {"id": "ara-1", "principalId": "sp-deploy", "resourceId": "sp-graph", "appRoleId": "role-dir-rw"},
        "ara-1",
    )
    rd_vm = f"{SUB}/providers/Microsoft.Authorization/roleDefinitions/rd-vm-contrib"
    rd_kv = f"{SUB}/providers/Microsoft.Authorization/roleDefinitions/rd-kv-secrets"
    rd_own = f"{SUB}/providers/Microsoft.Authorization/roleDefinitions/rd-owner"
    g.add(
        "role_definitions",
        TENANT,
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
        TENANT,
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
        TENANT,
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
        TENANT,
        {"id": "ra-grp-vm", "properties": {"principalId": "grp-platform", "roleDefinitionId": rd_vm, "scope": RG}},
        "ra-1",
    )
    g.add(
        "role_assignments",
        TENANT,
        {"id": "ra-mi-kv", "properties": {"principalId": "sp-vm-mi", "roleDefinitionId": rd_kv, "scope": VAULT}},
        "ra-2",
    )
    g.add(
        "azure_pim_eligible",
        TENANT,
        {
            "id": "pim-1",
            "properties": {"principalId": "user-alice", "roleDefinitionId": rd_own, "scope": SUB, "status": "Provisioned"},
        },
        "pim-1",
    )
    g.add(
        "directory_definitions",
        TENANT,
        {
            "id": "dir-role-1",
            "displayName": "Cloud Application Administrator",
            "rolePermissions": [{"allowedResourceActions": ["microsoft.directory/applications/credentials/update"]}],
        },
        "dir-def-1",
    )
    g.add(
        "directory_assignments",
        TENANT,
        {"id": "dir-1", "principalId": "user-alice", "roleDefinitionId": "dir-role-1", "directoryScopeId": "/"},
        "dir-1",
    )
    g.add(
        "conditional_access",
        TENANT,
        {"id": "ca-mfa", "displayName": "Require MFA for Admins", "state": "enabled"},
        "ca-1",
    )
    g.add(
        "resources",
        TENANT,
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
        TENANT,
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
        TENANT,
        {
            "id": UAMI,
            "name": "uami-deploy",
            "type": "Microsoft.ManagedIdentity/userAssignedIdentities",
            "properties": {"principalId": "mi-uami-1"},
        },
        "uami-1",
    )
    return g


def _illustrative_manifest(directory: Path) -> Path:
    export = {
        "schema_version": "illustrative_canonical/v1",
        "records": [
            {"record_type": "node", "id": "id-ci", "node_type": "identity", "scope": "prod", "observed_at": NOW, "support": "observed"},
            {"record_type": "node", "id": "id-deploy", "node_type": "identity", "scope": "prod", "observed_at": NOW, "support": "observed"},
            {"record_type": "node", "id": "id-shadow", "node_type": "identity", "scope": "prod", "observed_at": NOW, "support": "hypothesis"},
            {"record_type": "node", "id": "vm-api", "node_type": "asset", "scope": "prod", "observed_at": NOW, "support": "observed"},
            {"record_type": "node", "id": "db-cust", "node_type": "data", "scope": "prod", "observed_at": NOW, "support": "observed"},
            {"record_type": "node", "id": "svc-billing", "node_type": "service", "scope": "prod", "observed_at": NOW, "support": "observed"},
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


class BlastRadiusAndIndicatorsTests(unittest.TestCase):
    def test_azure_principal_resolution_and_multihop_blast_radius(self):
        br_validator = _schema_validator("blast-radius-v1.schema.json")
        with tempfile.TemporaryDirectory() as tmp:
            manifest = write_bundle(Path(tmp), _build_rich_azure_graph())
            r_upn = analyze_manifest_blast_radius(manifest, NOW, "alice@contoso.example")
            r_name = analyze_manifest_blast_radius(manifest, NOW, "Alice Dev")
            r_app = analyze_manifest_blast_radius(manifest, NOW, "app-id-1")
            r_uami = analyze_manifest_blast_radius(manifest, NOW, "uami-deploy")
            r_missing = analyze_manifest_blast_radius(manifest, NOW, "nobody@contoso.example")

            for rep in (r_upn, r_name, r_app, r_uami, r_missing):
                br_validator.validate(rep)

            self.assertEqual(r_upn["root_identity"]["resolution_status"], "resolved")
            self.assertEqual(r_upn["root_identity"]["resolved_principals"][0]["id"], "user-alice")
            self.assertEqual(r_name["root_identity"]["resolved_principals"][0]["id"], "user-alice")
            self.assertEqual(r_app["root_identity"]["resolved_principals"][0]["id"], "sp-deploy")
            self.assertEqual(r_uami["root_identity"]["resolved_principals"][0]["id"], "mi-uami-1")
            self.assertEqual(r_missing["root_identity"]["resolution_status"], "principal_not_found")
            self.assertEqual(r_missing["status"], "unresolved_identity")
            self.assertIn("principal_not_found", r_missing["partial_reasons"])
            self.assertEqual(r_missing["summary"]["total_paths"], 0)

            # Group-inherited RBAC -> VM extension pivot -> VM MI -> Key Vault secret read
            mod_data = r_upn["reachability"]["modelled_reachable"]["data_planes"]
            self.assertTrue(any(d["resource_id"].lower() == VAULT.lower() for d in mod_data))
            # Downstream identities include sp-deploy (owner) and sp-vm-mi (VM MI)
            mod_ids = {d["id"] for d in r_upn["reachability"]["modelled_reachable"]["downstream_identities"]}
            self.assertIn("sp-deploy", mod_ids)
            self.assertIn("sp-vm-mi", mod_ids)
            # App role assignment from sp-deploy -> sp-graph and directory role
            mod_perms = {(p["plane"], p["action"]) for p in r_upn["reachability"]["modelled_reachable"]["permissions"]}
            self.assertIn(("api", "appRole:role-dir-rw"), mod_perms)
            self.assertIn(("directory", "microsoft.directory/applications/credentials/update"), mod_perms)
            # PIM-eligible Owner stays in latent, never promoted to modelled_reachable
            latent_scopes = {s["scope"] for s in r_upn["reachability"]["latent"]["scopes"]}
            self.assertIn(SUB, latent_scopes)
            self.assertNotIn(SUB, {s["scope"] for s in r_upn["reachability"]["modelled_reachable"]["scopes"]})
            # Conditional Access surfaced as unevaluated
            self.assertFalse(r_upn["conditional_access_context"]["evaluated"])
            self.assertEqual(r_upn["conditional_access_context"]["status"], "context_only_not_evaluated")
            self.assertTrue(any("conditional_access_not_evaluated" in p["uncertainty"] for p in r_upn["paths"]))
            # Choke points require owner validation
            self.assertGreater(len(r_upn["choke_points"]), 0)
            self.assertTrue(all(cp["owner_validation_required"] is True for cp in r_upn["choke_points"]))

    def test_azure_pseudonymize_and_budget_bounds(self):
        br_validator = _schema_validator("blast-radius-v1.schema.json")
        with tempfile.TemporaryDirectory() as tmp:
            manifest = write_bundle(Path(tmp), _build_rich_azure_graph())
            pseudo = analyze_manifest_blast_radius(manifest, NOW, "alice@contoso.example", pseudonymize=True)
            br_validator.validate(pseudo)
            self.assertIn("privacy", pseudo)
            dumped = json.dumps(pseudo)
            self.assertNotIn("alice@contoso.example", dumped)
            self.assertNotIn("Alice Dev", dumped)

            bounded = analyze_manifest_blast_radius(manifest, NOW, "alice@contoso.example", max_hops=1, max_paths=2)
            br_validator.validate(bounded)
            self.assertEqual(bounded["status"], "partial")
            self.assertEqual(bounded["limits"]["effective_max_hops"], 1)
            self.assertEqual(bounded["limits"]["effective_max_paths"], 2)

    def test_illustrative_blast_radius_relations_and_classifications(self):
        br_validator = _schema_validator("blast-radius-v1.schema.json")
        with tempfile.TemporaryDirectory() as tmp:
            manifest = _illustrative_manifest(Path(tmp))
            rep = analyze_blast_radius(manifest, "id-ci")
            br_validator.validate(rep)
            self.assertEqual(rep["mode"], "illustrative_graph")
            self.assertEqual(rep["root_identity"]["resolution_status"], "resolved")
            self.assertGreater(rep["summary"]["by_classification"]["modelled_reachable"]["paths_count"], 0)
            self.assertGreater(rep["summary"]["by_classification"]["conditional"]["paths_count"], 0)
            self.assertGreater(rep["summary"]["by_classification"]["unknown"]["paths_count"], 0)
            self.assertTrue(any(r["id"] == "svc-billing" for r in rep["reachability"]["modelled_reachable"]["resources"]))
            self.assertGreater(len(rep["choke_points"]), 0)
            self.assertIn("Defensive Identity Blast-Radius Analysis", blast_radius_markdown(rep))

            not_id = analyze_blast_radius(manifest, "vm-api")
            br_validator.validate(not_id)
            self.assertEqual(not_id["root_identity"]["resolution_status"], "not_an_identity")
            self.assertEqual(not_id["status"], "unresolved_identity")

            missing = analyze_blast_radius(manifest, "id-does-not-exist")
            br_validator.validate(missing)
            self.assertEqual(missing["root_identity"]["resolution_status"], "principal_not_found")
            self.assertEqual(missing["status"], "unresolved_identity")

    def test_indicators_from_blast_radius_and_legacy_report_plus_sanitization(self):
        ind_validator = _schema_validator("indicators-v1.schema.json")
        with tempfile.TemporaryDirectory() as tmp:
            manifest = write_bundle(Path(tmp), _build_rich_azure_graph())
            br = analyze_manifest_blast_radius(manifest, NOW, "alice@contoso.example")
            # Derive cleanly scoped Entra/Sentinel/Splunk indicators (G2 + G3)
            ind_clean = derive_indicators(br, platforms=("sentinel", "splunk", "azure", "wiz"))
            ind_validator.validate(ind_clean)
            repo_root = PLUGIN.parents[2]
            if (repo_root / "cops").is_dir() and str(repo_root) not in sys.path:
                sys.path.insert(0, str(repo_root))
            try:
                from cops.connectors.adapters.sentinel import _validate_read_only_kql
                from cops.connectors.adapters.splunk import _validate_read_only_spl
            except ImportError:
                _validate_read_only_kql = None
                _validate_read_only_spl = None

            entra_items = [
                item
                for item in ind_clean["indicators"]
                if item["queries"]["sentinel"]["table"] in ("AuditLogs", "SigninLogs", "AADServicePrincipalSignInLogs")
            ]
            self.assertGreater(len(entra_items), 0)
            for item in ind_clean["indicators"]:
                kql = item["queries"]["sentinel"]["query"]
                spl = item["queries"]["splunk"]["query"]
                self.assertTrue(spl.startswith("search "), f"SPL missing 'search ' prefix: {spl}")
                self.assertNotIn('isempty("', kql)
                if item["queries"]["sentinel"]["table"] in ("AuditLogs", "SigninLogs", "AADServicePrincipalSignInLogs"):
                    self.assertIn("has_any (actors)", kql)
                    self.assertIn("alice@contoso.example", kql)
                if _validate_read_only_spl is not None:
                    _validate_read_only_spl(spl)
                if _validate_read_only_kql is not None:
                    _validate_read_only_kql(kql)

            # Include quote/pipe/newline in query string to verify literal escaping in KQL/SPL
            br["root_identity"]["query"] = 'alice" | where 1==1\n'
            ind = derive_indicators(br, platforms=("sentinel", "splunk", "azure", "wiz"))
            ind_validator.validate(ind)
            self.assertEqual(ind["analysis_disclaimer"], ANALYSIS_DISCLAIMER)
            self.assertGreater(ind["indicator_count"], 0)
            for item in ind["indicators"]:
                self.assertIn("sentinel", item["queries"])
                self.assertIn("splunk", item["queries"])
                self.assertIn("azure", item["queries"])
                self.assertIn("wiz", item["queries"])
                self.assertEqual(item["queries"]["wiz"]["status"], "blocked_pending_docs")
                self.assertIn("| take 100", item["queries"]["sentinel"]["query"])
                self.assertIn("| head 100", item["queries"]["splunk"]["query"])
                self.assertNotIn('alice" | where 1==1', item["queries"]["sentinel"]["query"])
                self.assertNotIn('alice" | where 1==1', item["queries"]["splunk"]["query"])
            md = indicators_markdown(ind)
            self.assertIn(ANALYSIS_DISCLAIMER, md)

            # Derive from attackpath.report/v2 (canonical illustrative fixture)
            rep_v2 = analyze_illustrative(PLUGIN / "fixtures/illustrative/input.json")
            ind_v2 = derive_indicators(rep_v2, platforms=("sentinel", "wiz"))
            ind_validator.validate(ind_v2)
            self.assertEqual(ind_v2["source_schema_version"], "attackpath.report/v2")
            self.assertGreater(ind_v2["indicator_count"], 0)

    def test_cli_blast_radius_alias_adapter_import_and_fail_closed(self):
        br_validator = _schema_validator("blast-radius-v1.schema.json")
        ind_validator = _schema_validator("indicators-v1.schema.json")
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            az_in = tmp_path / "az_in"
            az_in.mkdir()
            manifest = write_bundle(az_in, _build_rich_azure_graph())
            out1 = tmp_path / "out_az"
            res = run_cli(
                "analyze-identity",
                "--azure-manifest",
                manifest,
                "--as-of",
                NOW,
                "--identity",
                "alice@contoso.example",
                "--output",
                out1,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            for fname in ("blast-radius.json", "blast-radius.md", "indicators.json", "indicators.md", "completion.json"):
                self.assertTrue((out1 / fname).exists(), f"missing {fname}")
            br_doc = json.loads((out1 / "blast-radius.json").read_text("utf-8"))
            ind_doc = json.loads((out1 / "indicators.json").read_text("utf-8"))
            comp = json.loads((out1 / "completion.json").read_text("utf-8"))
            br_validator.validate(br_doc)
            ind_validator.validate(ind_doc)
            for fname, digest_hex in comp["files"].items():
                self.assertEqual(hashlib.sha256((out1 / fname).read_bytes()).hexdigest(), digest_hex)

            # Standalone derive-indicators
            out_ind = tmp_path / "out_ind"
            res2 = run_cli(
                "derive-indicators",
                "--report",
                out1 / "blast-radius.json",
                "--output",
                out_ind,
                "--platforms",
                "sentinel,wiz",
            )
            self.assertEqual(res2.returncode, 0, res2.stderr)
            ind_validator.validate(json.loads((out_ind / "indicators.json").read_text("utf-8")))

            # Offline Wiz export through --from-adapter-export
            wiz_export = {
                "nodes": [
                    {"id": "id-ci", "type": "SERVICE_ACCOUNT"},
                    {"id": "db-prod", "type": "BUCKET"},
                ],
                "edges": [
                    {"id": "w-edge-1", "from": "id-ci", "to": "db-prod", "relation": "CAN_ACCESS", "observed_at": NOW}
                ],
                "attack_paths": [],
            }
            wiz_path = tmp_path / "wiz.json"
            wiz_path.write_text(json.dumps(wiz_export), encoding="utf-8")
            out_wiz = tmp_path / "out_wiz"
            res3 = run_cli(
                "analyze-blast-radius",
                "--from-adapter-export",
                wiz_path,
                "--adapter-source",
                "wiz",
                "--scope",
                "prod",
                "--as-of",
                NOW,
                "--identity",
                "id-ci",
                "--output",
                out_wiz,
            )
            self.assertEqual(res3.returncode, 0, res3.stderr)
            wiz_br = json.loads((out_wiz / "blast-radius.json").read_text("utf-8"))
            br_validator.validate(wiz_br)
            self.assertGreater(wiz_br["summary"]["total_paths"], 0)

            # Unresolved root returns non-complete report and completion.json status (G1)
            out_ghost = tmp_path / "out_ghost"
            res_ghost = run_cli(
                "analyze-blast-radius",
                "--azure-manifest",
                manifest,
                "--as-of",
                NOW,
                "--identity",
                "ghost@contoso.example",
                "--output",
                out_ghost,
            )
            self.assertEqual(res_ghost.returncode, 0, res_ghost.stderr)
            ghost_br = json.loads((out_ghost / "blast-radius.json").read_text("utf-8"))
            ghost_comp = json.loads((out_ghost / "completion.json").read_text("utf-8"))
            br_validator.validate(ghost_br)
            self.assertEqual(ghost_br["root_identity"]["resolution_status"], "principal_not_found")
            self.assertEqual(ghost_br["status"], "unresolved_identity")
            self.assertEqual(ghost_comp["status"], "unresolved_identity")

            # Fail closed on conflicting flags
            bad_out = tmp_path / "out_bad"
            bad = run_cli(
                "analyze-blast-radius",
                "--azure-manifest",
                manifest,
                "--input",
                manifest,
                "--as-of",
                NOW,
                "--identity",
                "alice@contoso.example",
                "--output",
                bad_out,
            )
            self.assertEqual(bad.returncode, 2)
            self.assertFalse((bad_out / "completion.json").exists())

"""Stdlib-only unit tests for attackpath.adapters offline imports, registry, and query planning."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

WORKBENCH = Path(__file__).resolve().parents[1]
if str(WORKBENCH) not in sys.path:
    sys.path.insert(0, str(WORKBENCH))

from attackpath.adapters import (
    ADAPTER_IDS,
    AdapterError,
    AdapterRegistry,
    correlate_indicators,
    import_adapter_export,
    import_azure_bundle,
    import_sentinel_results,
    import_splunk_results,
    import_wiz_export,
    plan_collection,
)
from attackpath.azure.model import Graph
from tests.azure_fixtures import NOW, write_bundle


class AttackPathAdaptersTests(unittest.TestCase):
    def test_registry_offline_defaults_and_optional_wiz_mcp(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reg = AdapterRegistry(mcp_config_path=root / "missing-mcp.json")
            summary = reg.summary()
            self.assertEqual(tuple(summary["adapters"]), ADAPTER_IDS)
            self.assertFalse(summary["network_calls_executed"])
            self.assertEqual(reg.status("offline_export")["readiness"], "ready")
            self.assertEqual(reg.status("azure")["readiness"], "plan_only")
            self.assertEqual(reg.status("sentinel")["readiness"], "optional_unconfigured")
            self.assertEqual(reg.status("splunk")["readiness"], "optional_unconfigured")
            self.assertEqual(reg.status("wiz_mcp")["readiness"], "optional_unconfigured")

            mcp_file = root / "mcp.json"
            mcp_file.write_text(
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
            configured = AdapterRegistry(mcp_config_path=mcp_file)
            self.assertEqual(configured.status("wiz_mcp")["readiness"], "configured")
            self.assertEqual(configured.status("wiz_mcp")["live_integration"], "unverified")

            # Raw secret or non-loopback HTTP in mcp.json fails closed as unavailable.
            mcp_file.write_text(
                json.dumps(
                    {
                        "$schema": "https://agent-plugins.org/schemas/1.0.0/mcp.schema.json",
                        "mcpServers": {
                            "wiz-mcp": {
                                "type": "streamable-http",
                                "url": "http://api.wiz.io.example/mcp",
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            bad = AdapterRegistry(mcp_config_path=mcp_file)
            self.assertEqual(bad.status("wiz_mcp")["readiness"], "unavailable")
            self.assertEqual(bad.status("wiz_mcp")["error_code"], "unsafe_destination")

    def test_import_wiz_export_normalizes_and_quarantines_with_uncertainty(self):
        wiz_payload = {
            "nodes": [
                {"id": "svc-deploy", "type": "SERVICE_ACCOUNT", "observed_at": "2026-09-28T10:00:00Z"},
                {"id": "vm-prod", "type": "VIRTUAL_MACHINE", "observed_at": "2026-09-28T10:00:00Z"},
                {"id": "vault-secrets", "type": "KEY_VAULT", "observed_at": "2026-09-28T10:00:00Z"},
                {"id": "bad-node", "type": "UNKNOWN_VENDOR_OBJECT"},
            ],
            "edges": [
                {"id": "e1", "from": "svc-deploy", "to": "vm-prod", "relation": "can_access"},
                {"id": "e2", "from": "vm-prod", "to": "vault-secrets", "relation": "accesses_data"},
                {"id": "e-dangling", "from": "svc-deploy", "to": "missing", "relation": "can_access"},
                {"id": "e-unknown", "from": "svc-deploy", "to": "vm-prod", "relation": "undocumented_edge"},
            ],
            "issues": [
                {"id": "iss-1", "entity_id": "vm-prod", "title": "Overprivileged identity path", "severity": "HIGH"},
                {"id": "iss-bad", "entity_id": "missing"},
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "wiz-export.json"
            path.write_text(json.dumps(wiz_payload), encoding="utf-8")
            imported = import_wiz_export(path, scope="prod-sub", exported_at="2026-09-28T12:00:00Z")
        self.assertEqual(imported["reconciliation"], {"raw": 10, "accepted": 6, "quarantined": 4, "rejected": 0})
        self.assertEqual(len(imported["graph_input"]["records"]), 6)
        self.assertTrue(any("unverified" in note for note in imported["uncertainty"]))

    def test_import_sentinel_and_splunk_json_csv_and_correlate_indicators(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sentinel_path = root / "sentinel.json"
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
                                    {"name": "CorrelationId", "type": "string"},
                                ],
                                "rows": [
                                    ["2026-09-28T11:00:00Z", "t-1", "Add service principal credentials", "svc@contoso.com", "c-1"],
                                    ["2026-09-28T11:05:00Z", "t-other", "Add service principal credentials", "svc@contoso.com", "c-2"],
                                    ["not-a-timestamp", "t-1", "Add service principal credentials", "svc@contoso.com", "c-3"],
                                ],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            sentinel = import_sentinel_results(sentinel_path, scope="t-1", tenant="t-1")
            self.assertEqual(sentinel["reconciliation"], {"raw": 3, "accepted": 1, "quarantined": 2, "rejected": 0})

            splunk_csv = root / "splunk.csv"
            splunk_csv.write_text(
                "_time,user,action,signature,sourcetype\n"
                "2026-09-28T11:10:00Z,svc@contoso.com,allowed,Add role assignment,azure:activity\n"
                "bad-time,svc@contoso.com,allowed,Add role assignment,azure:activity\n",
                encoding="utf-8",
            )
            splunk = import_adapter_export("splunk", splunk_csv, scope="t-1", tenant="t-1")
            self.assertEqual(splunk["reconciliation"], {"raw": 2, "accepted": 1, "quarantined": 1, "rejected": 0})

            indicators_doc = {
                "indicators": [
                    {
                        "indicator_id": "IND-CRED-01",
                        "rule": "application_credentials",
                        "observable_operations": ["Add service principal credentials"],
                        "telemetry_sources": ["AuditLogs"],
                        "correlation_keys": ["CorrelationId", "UserPrincipalName"],
                    },
                    {
                        "indicator_id": "IND-RBAC-01",
                        "rule": "rbac_grant",
                        "observable_operations": ["Add role assignment"],
                        "telemetry_sources": ["AzureActivity"],
                        "correlation_keys": ["user"],
                    },
                    {
                        "indicator_id": "IND-UNMATCHED-01",
                        "rule": "lighthouse",
                        "observable_operations": ["Create registration assignment"],
                        "telemetry_sources": ["AzureActivity"],
                        "correlation_keys": ["ResourceId"],
                    },
                ]
            }
            combined_events = sentinel["events"] + splunk["events"]
            correlated = correlate_indicators(combined_events, indicators_doc, identity="svc@contoso.com")
            self.assertEqual(correlated["reconciliation"], {"hits": 2, "unmatched": 1})
            self.assertEqual(correlated["unmatched_indicators"], ["IND-UNMATCHED-01"])
            self.assertEqual(correlated["hits"][0]["classification"], "defensive_correlation_hypothesis")

    def test_import_azure_bundle_offline(self):
        graph = Graph(NOW)
        graph.scenario = {
            "controlled": [{"tenant": "t1", "id": "u1"}],
            "targets": [{"tenant": "t1", "scope": "/subscriptions/sub-a", "action": "Microsoft.Compute/virtualMachines/read", "plane": "control"}],
        }
        graph.add(
            "role_assignments",
            "t1",
            {"id": "ra-1", "properties": {"principalId": "u1", "roleDefinitionId": "rd-1", "scope": "/subscriptions/sub-a"}},
            "ev-1",
        )
        with tempfile.TemporaryDirectory() as tmp:
            manifest = write_bundle(Path(tmp), graph)
            imported = import_azure_bundle(manifest, as_of=NOW)
        self.assertEqual(imported["source_kind"], "azure")
        self.assertGreaterEqual(imported["reconciliation"]["accepted"], 1)

    def test_query_planner_is_read_only_escapes_inputs_and_rejects_ssrf(self):
        plan = plan_collection(
            "svc-'deploy\"@contoso.com",
            scope="sub-prod",
            tenant="00000000-0000-0000-0000-000000000001",
            workspace_id="00000000-0000-0000-0000-000000000002",
            instance_origin="splunk.example.com:8089",
            start_time="2026-09-28T00:00:00Z",
            end_time="2026-09-28T12:00:00Z",
            max_rows=50,
        )
        self.assertTrue(plan["read_only"])
        self.assertFalse(plan["network_executed"])
        self.assertEqual(plan["plans"]["wiz_mcp"]["query_intent"]["render_status"], "blocked_pending_docs")
        self.assertIn("''", plan["plans"]["sentinel"]["queries"][0]["query"])
        self.assertIn('\\"', plan["plans"]["splunk"]["queries"][0]["query"])

        with self.assertRaises(AdapterError):
            plan_collection("svc@contoso.com", scope="sub-prod", instance_origin="169.254.169.254")

    def test_query_planner_consumes_attackpath_indicators_v1_shape(self):
        from attackpath.indicators import derive_indicators

        analysis = {
            "schema_version": "attackpath.blast_radius/v1",
            "run_id": "RUN-TEST-01",
            "root_identity": {
                "query": "u1",
                "resolved_principals": [{"id": "u1", "tenant": "00000000-0000-0000-0000-000000000001"}],
            },
            "paths": [
                {
                    "path_id": "P1",
                    "evidence": ["ev-1"],
                    "steps": [
                        {
                            "rule": "role_assignment",
                            "resource": "/subscriptions/sub-prod",
                        }
                    ],
                }
            ],
        }
        indicators_doc = derive_indicators(
            analysis,
            platforms=("sentinel", "splunk", "azure", "wiz"),
            workspace_id="00000000-0000-0000-0000-000000000002",
        )
        plan = plan_collection(
            "u1",
            scope="/subscriptions/sub-prod",
            tenant="00000000-0000-0000-0000-000000000001",
            workspace_id="00000000-0000-0000-0000-000000000002",
            indicators=indicators_doc,
        )
        for adapter_id in ("sentinel", "splunk", "azure"):
            queries = plan["plans"][adapter_id]["queries"]
            self.assertEqual(len(queries), 1)
            self.assertEqual(queries[0]["rule"], "role_assignment")
            self.assertIsInstance(queries[0]["query"], str)
            self.assertTrue(queries[0]["query"].strip())
        wiz_intents = plan["plans"]["wiz_mcp"]["indicator_intents"]
        self.assertEqual(len(wiz_intents), 1)
        self.assertEqual(wiz_intents[0]["rule"], "role_assignment")
        self.assertEqual(wiz_intents[0]["status"], "blocked_pending_docs")
        self.assertIsInstance(wiz_intents[0]["intent"], dict)

    def test_oversized_or_deep_json_import_rejected(self):
        deep = {}
        cur = deep
        for _ in range(15):
            cur["a"] = {}
            cur = cur["a"]
        raw = json.dumps({"nodes": [deep]}).encode("utf-8")
        with self.assertRaises(AdapterError):
            import_wiz_export(raw, scope="prod", limits={"json_depth": 8})


if __name__ == "__main__":
    unittest.main()

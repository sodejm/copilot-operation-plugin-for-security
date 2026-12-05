"""Offline acceptance for distinct stateless skills and checkpointed composition."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from cops.catalog import ROOT
from cops.cli import build_parser
from cops.workflows.detection_quality import STAGES
from tests import test_defensive_commands as commands
from tests.test_copilot_entry import TRACE, CopilotClient

DIRECT = ("telemetry-proof-tracing", "exposure-triage")
FLOW = "bundled-defensive-review"


class DefensiveCompositionTests(unittest.TestCase):
    cli = commands.DefensiveCommandTests.cli
    tool = commands.DefensiveCommandTests.tool

    def assert_reports(self, reports):
        self.assertEqual([r["skill_id"] for r in reports], list(DIRECT))
        for report in reports:
            self.assertEqual(report["status"], "verified")
            self.assertFalse(report["resumable"])
            self.assertNotIn("run_id", report)
            self.assertEqual(report["disposition"], "evaluated")
            self.assertIn("synthetic", report["evidence_scope"])
        proof, exposure = (r["report"] for r in reports)
        self.assertEqual(proof["schema_version"], "cops.proof-report/v1")
        self.assertEqual(proof["pipeline_health"], "healthy")
        self.assertEqual(proof["summary"]["observed_stages_count"], 5)
        self.assertEqual(exposure["schema_version"], "cops.exposure-triage-report/v1")
        self.assertEqual(exposure["summary"]["total_items"], 7)
        self.assertEqual(exposure["summary"]["investigation_required_count"], 2)
        self.assertTrue(all(item["supporting_evidence"] for item in exposure["queue"]))

    def test_two_direct_cli_and_mcp_skills_create_no_state(self):
        with tempfile.TemporaryDirectory() as raw:
            state = Path(raw) / "absent-state"
            reports = []
            for skill in DIRECT:
                result = self.cli(state, "run", skill, "--json")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stderr, "")
                reports.append(json.loads(result.stdout))
                human = self.cli(state, "run", skill)
                self.assertEqual(human.returncode, 0, human.stderr)
                self.assertIn(skill, human.stdout)
            self.assert_reports(reports)
            with CopilotClient(state) as chat:
                listing = chat.send("tools/list", {})
                schema = next(t for t in listing["tools"] if t["name"] == "cops.run_skill")["inputSchema"]
                self.assertTrue(set(DIRECT) <= set(schema["properties"]["skill_id"]["enum"]))
                self.assert_reports([self.tool(chat, "cops.run_skill", {"skill_id": skill}) for skill in DIRECT])
                fixture_id = reports[0]["report"]["run_id"]
                self.assertEqual(self.tool(chat, "cops.resume", {"run_id": fixture_id})["status"], "failed")
            self.assertFalse(state.exists())

    def test_composed_mcp_flow_resumes_in_cli_and_reevaluates_fast_skills(self):
        with tempfile.TemporaryDirectory() as raw:
            state = Path(raw)
            with CopilotClient(state) as chat:
                first = self.tool(chat, "cops.run_flow", {"flow_id": FLOW, "inputs": {}})
            self.assertEqual(first["status"], "verified")
            self.assertTrue(first["resumable"])
            self.assertEqual(first["flow_id"], FLOW)
            self.assertEqual([s["skill_id"] for s in first["skills"]], ["detection-quality-review", *DIRECT])
            self.assert_reports(first["skills"][1:])
            result = self.cli(state, "resume", first["run_id"], "--json")
            self.assertEqual(result.returncode, 0, result.stderr)
            replay = json.loads(result.stdout)
            self.assertEqual(replay["flow_id"], FLOW)
            self.assertEqual([s["disposition"] for s in replay["skills"][0]["report"]["suites"]], ["reused"] * 2)
            self.assert_reports(replay["skills"][1:])
            self.assertNotIn(raw, result.stdout)

    def test_interrupted_composition_resumes_existing_engine_receipts(self):
        with tempfile.TemporaryDirectory() as raw:
            state = Path(raw)
            trace = TRACE.replace(
                "runpy.run_module('cops.copilot', run_name='__main__')", "runpy.run_module('cops', run_name='__main__')"
            )
            stopped = subprocess.run(
                [sys.executable, "-c", trace, "run", FLOW, "--json"],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=30,
                env={**os.environ, "XDG_STATE_HOME": raw, "CALL_LOG": str(state / "calls"), "STOP_BEFORE": STAGES[1]},
            )
            self.assertEqual(stopped.returncode, 75, stopped.stderr)
            run_id = stopped.stderr.strip().split()[-1]
            with CopilotClient(state, trace=True) as chat:
                report = self.tool(chat, "cops.resume", {"run_id": run_id})
            self.assertEqual(report["flow_id"], FLOW)
            detection = report["skills"][0]["report"]
            self.assertEqual([s["disposition"] for s in detection["suites"]], ["reused", "evaluated"])
            self.assert_reports(report["skills"][1:])
            self.assertEqual((state / "calls").read_text().splitlines(), list(STAGES))

    def test_reject_fast_skill_paths_commands_and_flow_namespace_without_state(self):
        with tempfile.TemporaryDirectory() as raw:
            state = Path(raw) / "absent-state"
            with CopilotClient(state) as chat:
                for name, arguments in (
                    ("cops.run_skill", {"skill_id": DIRECT[0], "inputs": {"manifest": "/tmp/private"}}),
                    ("cops.run_skill", {"skill_id": DIRECT[1], "inputs": {"command": "id"}}),
                    ("cops.run_skill", {"skill_id": FLOW}),
                    ("cops.run_flow", {"flow_id": DIRECT[0]}),
                    ("cops.run_flow", {"flow_id": FLOW, "inputs": {"skills": ["active-discovery"]}}),
                    ("cops.run_skill", {"skill_id": []}),
                ):
                    self.assertEqual(self.tool(chat, name, arguments)["status"], "failed")
            self.assertFalse(state.exists())

    def test_failed_fast_stage_preserves_flow_id_for_fresh_process_retry(self):
        fault = """
import runpy, subprocess
from cops import defensive
def fail(*args, **kwargs):
    raise subprocess.CalledProcessError(1, ['fixed-evaluator'], stderr='private evaluator detail')
defensive.evaluate = fail
runpy.run_module('cops', run_name='__main__')
"""
        with tempfile.TemporaryDirectory() as raw:
            state = Path(raw)
            stopped = subprocess.run(
                [sys.executable, "-c", fault, "run", FLOW, "--json"],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=30,
                env={**os.environ, "XDG_STATE_HOME": raw},
            )
            self.assertEqual(stopped.returncode, 1, stopped.stderr)
            failed = json.loads(stopped.stdout)
            self.assertEqual(failed["status"], "failed")
            self.assertTrue(failed["resumable"])
            self.assertEqual(failed["flow_id"], FLOW)
            self.assertEqual(len(failed["skills"]), 1)
            self.assertNotIn("private evaluator detail", stopped.stdout + stopped.stderr)
            with CopilotClient(state) as chat:
                retried = self.tool(chat, "cops.resume", {"run_id": failed["run_id"]})
            self.assertEqual(retried["status"], "verified")
            self.assertEqual(retried["run_id"], failed["run_id"])
            self.assertEqual([s["disposition"] for s in retried["skills"][0]["report"]["suites"]], ["reused"] * 2)
            self.assert_reports(retried["skills"][1:])

    def test_install_target_alias_selects_the_same_client(self):
        parser = build_parser()
        for option in ("--client", "--target"):
            args = parser.parse_args(["install-skills", option, "codex", "--root", "/tmp/example"])
            self.assertEqual(args.client, "codex")


if __name__ == "__main__":
    unittest.main()

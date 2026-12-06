"""Public CLI and MCP acceptance for the bounded offline command spine."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from cops.catalog import ROOT
from cops.workflows.detection_quality import STAGES
from tests.test_copilot_entry import TRACE, CopilotClient


class DefensiveCommandTests(unittest.TestCase):
    def cli(self, state, *args):
        return subprocess.run(
            [sys.executable, "-m", "cops", *args],
            cwd=ROOT,
            env={**os.environ, "XDG_STATE_HOME": str(state)},
            capture_output=True,
            text=True,
            timeout=30,
        )

    def tool(self, chat, name, arguments):
        result = chat.send("tools/call", {"name": name, "arguments": arguments})
        return json.loads(result["content"][0]["text"])

    def test_list_preserves_plugins_and_describes_runnable_skills(self):
        with tempfile.TemporaryDirectory() as raw:
            old = self.cli(Path(raw), "list")
            self.assertEqual(old.returncode, 0, old.stderr)
            self.assertIn("OFFLINE", old.stdout)
            listing = self.cli(Path(raw), "list", "--skills", "--json")
            self.assertEqual(listing.returncode, 0, listing.stderr)
            catalog = json.loads(listing.stdout)
            self.assertEqual(
                [s["skill_id"] for s in catalog["skills"]],
                ["detection-quality-review", "telemetry-proof-tracing", "exposure-triage"],
            )
            self.assertEqual(
                [s["flow_id"] for s in catalog["flows"]],
                ["bundled-detection-quality", "bundled-defensive-review"],
            )
            self.assertEqual(catalog["skills"][0]["inputs"], {})
            self.assertIn("offline", catalog["skills"][0]["readiness"])

    def test_cli_run_and_mcp_resume(self):
        with tempfile.TemporaryDirectory() as raw:
            state = Path(raw)
            completed = self.cli(state, "run", "detection-quality-review", "--json")
            self.assertEqual(completed.returncode, 0, completed.stderr)
            report = json.loads(completed.stdout)
            self.assertEqual(report["status"], "verified")
            self.assertEqual(report["totals"]["total_cases"], 18)
            self.assertIn(report["run_id"], completed.stderr)
            with CopilotClient(state) as chat:
                resumed = self.tool(chat, "cops.resume", {"run_id": report["run_id"]})
            self.assertEqual([s["disposition"] for s in resumed["suites"]], ["reused", "reused"])
            self.assertNotIn(raw, json.dumps(resumed))

    def test_mcp_synchronous_skill_and_flow_to_cli_resume(self):
        with tempfile.TemporaryDirectory() as raw:
            state = Path(raw)
            with CopilotClient(state) as chat:
                listing = self.tool(chat, "cops.list_skills", {})
                self.assertEqual(listing["status"], "ready")
                direct = self.tool(chat, "cops.run_skill", {"skill_id": "detection-quality-review", "inputs": {}})
                flow = self.tool(chat, "cops.run_flow", {"flow_id": "bundled-detection-quality"})
            self.assertEqual(direct["status"], "verified")
            self.assertEqual(flow["flow_id"], "bundled-detection-quality")
            self.assertEqual(flow["status"], "verified")
            result = self.cli(state, "resume", flow["run_id"], "--json")
            self.assertEqual(result.returncode, 0, result.stderr)
            replay = json.loads(result.stdout)
            self.assertEqual(replay["flow_id"], flow["flow_id"])
            self.assertEqual([s["disposition"] for s in replay["suites"]], ["reused", "reused"])
            self.assertNotIn(raw, result.stdout)

    def test_reject_untrusted_selection_and_inputs_without_state(self):
        with tempfile.TemporaryDirectory() as raw:
            state = Path(raw)
            for value in ("../detection-quality-review", "active-discovery", "bundled-detection-quality;id"):
                result = self.cli(state, "run", value, "--json")
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(json.loads(result.stdout)["status"], "failed")
            with CopilotClient(state) as chat:
                for name, args in (
                    ("cops.list_skills", {"extra": True}),
                    ("cops.run_skill", {"skill_id": "detection-quality-review", "inputs": {"command": "id"}}),
                    ("cops.run_skill", {"skill_id": "bundled-detection-quality"}),
                    ("cops.run_flow", {"flow_id": "detection-quality-review"}),
                    ("cops.run_flow", {"flow_id": "bundled-detection-quality", "inputs": []}),
                    ("cops.resume", {"run_id": "../outside"}),
                    ("cops.resume", {"run_id": "0" * 32, "extra": True}),
                ):
                    self.assertEqual(self.tool(chat, name, args)["status"], "failed")
            self.assertEqual(list(state.rglob("checkpoint.sqlite3")), [])

    def test_changed_registry_prerequisites_reject_cli_and_mcp_without_state(self):
        fault = """
import json, runpy, sys
from dataclasses import replace
from cops.workflows import detection_quality as pilot
profile = pilot.get_specialist(pilot.SPECIALIST)
changed = json.loads(sys.argv.pop(1))
pilot.get_specialist = lambda *args: replace(profile, **changed)
entrypoint = sys.argv.pop(1)
runpy.run_module(entrypoint, run_name='__main__')
"""
        for changed in (
            {"tools": ["detectionquality"]},
            {"required_permissions": ["read_supplied_artifacts"]},
            {"required_permissions": ["read_supplied_local_evidence", "network_access"]},
            {"interactive_authorization_required": True},
        ):
            with self.subTest(changed=changed), tempfile.TemporaryDirectory() as raw:
                state = Path(raw) / "absent-state"
                env = {**os.environ, "XDG_STATE_HOME": str(state)}
                command = [sys.executable, "-c", fault, json.dumps(changed)]
                result = subprocess.run(
                    [*command, "cops", "run", "detection-quality-review", "--json"],
                    cwd=ROOT,
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(json.loads(result.stdout)["status"], "failed")
                message = {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "cops.run_skill", "arguments": {"skill_id": "detection-quality-review"}},
                }
                mcp = subprocess.run(
                    [*command, "cops.copilot"],
                    cwd=ROOT,
                    env=env,
                    input=json.dumps(message) + "\n",
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(mcp.returncode, 0, mcp.stderr)
                reply = json.loads(mcp.stdout)["result"]
                self.assertTrue(reply["isError"])
                self.assertEqual(json.loads(reply["content"][0]["text"])["status"], "failed")
                self.assertNotIn(raw, result.stdout + result.stderr + mcp.stdout + mcp.stderr)
                self.assertFalse(state.exists())

    def test_malformed_tool_envelopes_keep_server_available(self):
        with tempfile.TemporaryDirectory() as raw:
            messages = [
                {"jsonrpc": "2.0", "id": index, "method": "tools/call", "params": params}
                for index, params in enumerate(
                    (
                        {"name": []},
                        {"name": {}},
                        {"name": None},
                        {"name": "cops.run_skill", "arguments": []},
                    ),
                    start=1,
                )
            ]
            messages.append({"jsonrpc": "2.0", "id": 5, "method": "ping"})
            result = subprocess.run(
                [sys.executable, "-m", "cops.copilot"],
                cwd=ROOT,
                env={**os.environ, "XDG_STATE_HOME": raw},
                input="".join(json.dumps(message) + "\n" for message in messages),
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            responses = [json.loads(line) for line in result.stdout.splitlines()]
            self.assertEqual([reply["error"]["code"] for reply in responses[:-1]], [-32602] * 4)
            self.assertEqual(responses[-1]["result"], {})
            self.assertEqual(list(Path(raw).rglob("checkpoint.sqlite3")), [])

    def test_interrupted_cli_flow_resumes_without_repeating_accepted_suite(self):
        with tempfile.TemporaryDirectory() as raw:
            state = Path(raw)
            trace = TRACE.replace(
                "runpy.run_module('cops.copilot', run_name='__main__')", "runpy.run_module('cops', run_name='__main__')"
            )
            stopped = subprocess.run(
                [sys.executable, "-c", trace, "run", "bundled-detection-quality", "--json"],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=30,
                env={**os.environ, "XDG_STATE_HOME": raw, "CALL_LOG": str(state / "calls"), "STOP_BEFORE": STAGES[1]},
            )
            self.assertEqual(stopped.returncode, 75, stopped.stderr)
            run_id = stopped.stderr.strip().split()[-1]
            self.assertRegex(run_id, r"^[0-9a-f]{32}$")
            self.assertEqual((state / "calls").read_text().splitlines(), [STAGES[0]])
            with CopilotClient(state, trace=True) as chat:
                report = self.tool(chat, "cops.resume", {"run_id": run_id})
            self.assertEqual(report["flow_id"], "bundled-detection-quality")
            self.assertEqual([s["disposition"] for s in report["suites"]], ["reused", "evaluated"])
            self.assertEqual((state / "calls").read_text().splitlines(), list(STAGES))

    def test_legacy_ticket_can_resume_in_cli_without_operation_metadata(self):
        with tempfile.TemporaryDirectory() as raw:
            state = Path(raw)
            with CopilotClient(state) as chat:
                ticket = chat.call(request="Review both bundled Detection Quality fixture sets and summarize the gaps.")
            next(state.rglob("operation.json")).unlink()
            result = self.cli(state, "resume", ticket["run_id"], "--json")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["status"], "verified")

    def test_missing_or_tampered_state_is_bounded(self):
        with tempfile.TemporaryDirectory() as raw:
            state = Path(raw)
            result = self.cli(state, "resume", "0" * 32, "--json")
            self.assertEqual(result.returncode, 1)
            self.assertNotIn(raw, result.stdout)
            report = json.loads(self.cli(state, "run", "detection-quality-review", "--json").stdout)
            metadata = next(state.rglob("operation.json"))
            metadata.write_text('{"skill_id":"active-discovery"}')
            result = self.cli(state, "resume", report["run_id"], "--json")
            self.assertEqual(result.returncode, 1)
            self.assertNotIn(raw, result.stdout)


if __name__ == "__main__":
    unittest.main()

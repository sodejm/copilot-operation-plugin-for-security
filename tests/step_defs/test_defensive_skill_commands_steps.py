"""Operator journeys through the shared offline command surface."""

import json
import os
import subprocess
import sys

from pytest_bdd import given, scenarios, then, when

from cops.catalog import ROOT
from tests.test_copilot_entry import CopilotClient

scenarios("../../specs/features/defensive_skill_commands.feature")


@given("an operator has the bundled defensive fixture skill", target_fixture="operator")
def operator(tmp_path):
    return {"state": tmp_path}


def cli(operator, *args):
    return subprocess.run(
        [sys.executable, "-m", "cops", *args, "--json"],
        cwd=ROOT,
        env={**os.environ, "XDG_STATE_HOME": str(operator["state"])},
        capture_output=True,
        text=True,
        timeout=30,
    )


@when("the operator runs the skill using the public CLI")
def run(operator):
    result = cli(operator, "run", "detection-quality-review")
    assert result.returncode == 0, result.stderr
    operator["report"] = json.loads(result.stdout)


@when("resumes its run ID using MCP")
def resume(operator):
    with CopilotClient(operator["state"]) as chat:
        result = chat.send("tools/call", {"name": "cops.resume", "arguments": {"run_id": operator["report"]["run_id"]}})
    operator["report"] = json.loads(result["content"][0]["text"])


@then("the accepted detection suites are reused")
def reused(operator):
    assert operator["report"]["status"] == "verified"
    assert [s["disposition"] for s in operator["report"]["suites"]] == ["reused", "reused"]


@then("the review identifies synthetic fixture evidence boundaries")
def evidence(operator):
    assert operator["report"]["evidence_scope"] == "bundled synthetic fixtures, offline reference evaluator"
    assert operator["report"]["totals"]["schema_error_cases"] == 3


@when("the operator requests an unlisted skill using the public CLI")
def unlisted(operator):
    operator["result"] = cli(operator, "run", "active-discovery")


@then("the request fails without preparing any run")
def rejected(operator):
    assert operator["result"].returncode == 1
    assert json.loads(operator["result"].stdout)["status"] == "failed"
    assert list(operator["state"].rglob("checkpoint.sqlite3")) == []


@when("the operator runs telemetry proof and exposure triage directly")
def direct_skills(operator):
    operator["reports"] = []
    for skill in ("telemetry-proof-tracing", "exposure-triage"):
        result = cli(operator, "run", skill)
        assert result.returncode == 0, result.stderr
        assert result.stderr == ""
        operator["reports"].append(json.loads(result.stdout))


@then("their canonical offline reports contain different evidence")
def distinct_reports(operator):
    proof, exposure = (r["report"] for r in operator["reports"])
    assert proof["schema_version"] == "cops.proof-report/v1"
    assert proof["summary"]["observed_stages_count"] == 5
    assert exposure["schema_version"] == "cops.exposure-triage-report/v1"
    assert exposure["summary"]["total_items"] == 7


@then("no durable run state or resume ID is allocated")
def stateless(operator):
    assert not (operator["state"] / "cops").exists()
    assert all(not r["resumable"] and "run_id" not in r for r in operator["reports"])

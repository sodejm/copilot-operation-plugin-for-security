"""Verify the consolidated package through its portable entrypoints."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from cops.catalog import CatalogError, find_plugin
from cops.portable import export_portable_package
from cops.routing.handoff import accept_specialist_handoff, propose_specialist_handoff

ROOT = Path(__file__).resolve().parents[1]
PACKAGE_ID = "governance-evidence-workbench"
SKILL_ID = "compliance-posture-workbench"
SPECIALIST_ID = "cops-compliance-auditor"


def test_exported_governance_evidence_assessment_and_report(tmp_path: Path) -> None:
    record = find_plugin(PACKAGE_ID)
    package = tmp_path / "installed-package"
    export_portable_package(ROOT / record.path, package)
    common = ["--input", str(package / "examples/input.json"), "--as-of", "2026-10-15T12:00:00Z"]
    report_flags = [
        "--report-id",
        "report-demo",
        "--engagement-id",
        "eng-demo",
        "--scenario-id",
        "COPS-DEMO",
        "--result-id",
        "res-demo",
        "--target",
        "fixture:compliance-demo",
    ]

    def run(script: str, args: list[str]) -> str:
        result = subprocess.run(
            [sys.executable, "-I", str(package / "scripts" / script), *args],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        return result.stdout

    assessment = run("assess.py", common)
    assert run("assess.py", ["compliance_evidence", *common]) == assessment
    assert json.loads(assessment)["schema_version"] == "cops.artifact-assessment/v1"
    report = run("report.py", [*common, *report_flags])
    assert run("report.py", ["compliance_evidence", *common, *report_flags]) == report
    parsed = json.loads(report)
    assert parsed["schema_version"] == "cops.assessment-report/v1"
    assert parsed["coverage"][0]["provenance"] == "imported"
    assert parsed["coverage"][0]["status"] in {"partial", "not_assessed"}


def test_governance_skill_resolves_to_consolidated_package() -> None:
    record = find_plugin(PACKAGE_ID)
    skill = Path(record.path) / "skills" / SKILL_ID / "SKILL.md"
    proposal = propose_specialist_handoff(
        {"engagement_id": "eng-governance", "operator": "reviewer"},
        {"plan_id": "plan-governance", "target": "fixture:compliance-demo"},
        "Summarize compliance evidence from a saved bundle",
        "planner",
        specialist_id=SPECIALIST_ID,
        workflow_skill_id=SKILL_ID,
        capability_id=SPECIALIST_ID,
    )

    accepted = accept_specialist_handoff(proposal, SPECIALIST_ID)

    assert accepted.status == "accepted"
    resolved = accepted.task["workflow_target"]

    assert resolved["implementation"] == skill.as_posix()
    assert resolved["implementation_digest"] == "sha256:" + hashlib.sha256((ROOT / skill).read_bytes()).hexdigest()
    with pytest.raises(CatalogError, match=PACKAGE_ID):
        find_plugin(SKILL_ID)

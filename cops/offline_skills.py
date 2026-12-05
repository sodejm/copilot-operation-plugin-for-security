"""Fixed read-only adapters for two canonical bundled synthetic fixture evaluators."""

import json
import subprocess
import sys
from pathlib import Path

TELEMETRY_ID = "telemetry-proof-tracing"
EXPOSURE_ID = "exposure-triage"
SKILLS = (
    {
        "skill_id": TELEMETRY_ID,
        "native_skill_id": f"cops-{TELEMETRY_ID}",
        "description": "Trace a bundled synthetic marker through five recorded telemetry stages.",
        "triggers": ["telemetry proof", "missing pipeline evidence"],
        "inputs": {},
        "readiness": "offline_reference_evaluator",
        "resumable": False,
        "evidence_scope": "Bundled synthetic Cribl/Splunk records only; no pipeline or live-service access.",
    },
    {
        "skill_id": EXPOSURE_ID,
        "native_skill_id": f"cops-{EXPOSURE_ID}",
        "description": "Prioritize a bundled synthetic exposure inventory using supplied advisory and reachability facts.",
        "triggers": ["exposure triage", "vulnerability prioritization"],
        "inputs": {},
        "readiness": "offline_reference_evaluator",
        "resumable": False,
        "evidence_scope": "Bundled synthetic inventory and advisory facts only; no scanning or advisory refresh.",
    },
)


def evaluate(skill_id: str, root: Path) -> dict:
    """Launch only canonical evaluators with fixed fixture paths and stdout output."""
    if skill_id == TELEMETRY_ID:
        package = root / "plugins/logging-telemetry/telemetry-proof-pack"
        fixture = package / "fixtures/routes/cribl-splunk-route"
        arguments = [
            str(package / "proofpack/cli.py"),
            "trace",
            "--manifest",
            str(fixture / "manifest.json"),
            "--evidence-dir",
            str(fixture),
            "--json",
        ]
        schema = "cops.proof-report/v1"
    elif skill_id == EXPOSURE_ID:
        package = root / "plugins/vulnerability-management/exposure-triage-workbench"
        # Isolated Python has no ambient PYTHONPATH; this constant bootstrap adds only the canonical package.
        bootstrap = (
            "import sys;sys.path.insert(0,sys.argv[1]);"
            "from exposuretriage.cli import main;raise SystemExit(main(sys.argv[2:]))"
        )
        arguments = [
            "-c",
            bootstrap,
            str(package),
            "triage",
            "--input",
            str(package / "fixtures/bundles/synthetic-enterprise/bundle.json"),
            "--stdout",
            "--json",
        ]
        schema = "cops.exposure-triage-report/v1"
    else:
        raise ValueError("Unknown fixed offline skill.")
    process = subprocess.run(
        [sys.executable, "-I", "-B", *arguments], cwd=root, capture_output=True, text=True, timeout=30, check=True
    )
    report = json.loads(process.stdout)
    if not isinstance(report, dict) or report.get("schema_version") != schema:
        raise ValueError("Unexpected canonical report.")
    descriptor = next(skill for skill in SKILLS if skill["skill_id"] == skill_id)
    return {
        "status": "verified",
        "skill_id": skill_id,
        "native_skill_id": descriptor["native_skill_id"],
        "resumable": False,
        "disposition": "evaluated",
        "evidence_scope": descriptor["evidence_scope"],
        "report": report,
    }

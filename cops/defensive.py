"""Thin, allowlisted CLI/MCP spine for existing offline defensive primitives."""

import hashlib
import json
import os
import re
import sqlite3
import subprocess
import sys
import uuid
from pathlib import Path

from .catalog import ROOT
from .offline_skills import SKILLS, evaluate
from .workflows.detection_quality import STAGES, prepare_review, render, review_package, run_review

SKILL_ID = "detection-quality-review"
FLOW_ID = "bundled-detection-quality"
COMPOSITE_FLOW_ID = "bundled-defensive-review"
SKILL_IDS = (SKILL_ID, *(skill["skill_id"] for skill in SKILLS))
FLOW_IDS = (FLOW_ID, COMPOSITE_FLOW_ID)
ERRORS = (ValueError, KeyError, OSError, sqlite3.Error, subprocess.SubprocessError)


def failed(message: str = "COPS could not open or verify this local fixture review.") -> dict:
    return {"status": "failed", "message": message}


def list_skills() -> dict:
    """Advertise executable presets only; the package catalog remains separate."""
    return {
        "status": "ready",
        "skills": [
            {
                "skill_id": SKILL_ID,
                "native_skill_id": f"cops-{SKILL_ID}",
                "description": "Review bundled Sentinel KQL and Splunk SPL detections against synthetic cases.",
                "triggers": ["detection rule quality", "missing detection telemetry", "KQL or SPL fixture review"],
                "inputs": {},
                "readiness": "offline_reference_evaluator",
                "resumable": True,
                "evidence_scope": "Bundled synthetic fixtures only; no native KQL/SPL or live-service verification.",
            },
            *SKILLS,
        ],
        "flows": [
            {
                "flow_id": FLOW_ID,
                "description": "Evaluate both bundled detection suites and combine their gaps into a review.",
                "skill_id": SKILL_ID,
                "stages": list(STAGES),
                "inputs": {},
                "readiness": "offline_reference_evaluator",
                "resumable": True,
            },
            {
                "flow_id": COMPOSITE_FLOW_ID,
                "description": "Combine detection quality, telemetry proof and exposure triage on bundled synthetic fixtures.",
                "skill_ids": list(SKILL_IDS),
                "inputs": {},
                "readiness": "offline_reference_evaluator",
                "resumable": True,
                "resume_behavior": "Reuse accepted detection receipts; reevaluate stateless telemetry and exposure stages.",
            },
        ],
    }


def run_store(root: Path = ROOT) -> Path:
    state = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state")
    if not state.is_absolute():
        raise ValueError("State directory must be absolute.")
    checkout = hashlib.sha256(os.fsencode(root)).hexdigest()[:24]
    # Retain the legacy location so old Copilot tickets also work with resume.
    return state / "cops" / "copilot" / checkout


def prepare(root: Path = ROOT, *, flow_id: str | None = None) -> str:
    if flow_id is not None and flow_id not in FLOW_IDS:
        raise ValueError("Unknown offline flow.")
    package = review_package(root, None)
    run_id = uuid.uuid4().hex
    store = run_store(root)
    store.mkdir(mode=0o700, parents=True, exist_ok=True)
    directory = prepare_review(package, store / run_id)
    metadata = {"skill_id": SKILL_ID, "flow_id": flow_id}
    (directory / "operation.json").write_text(json.dumps(metadata), encoding="utf-8")
    return run_id


def resume(run_id: object, root: Path = ROOT) -> dict:
    if not isinstance(run_id, str) or re.fullmatch(r"[0-9a-f]{32}", run_id) is None:
        return failed("Supply one valid run ID from this checkout.")
    directory = run_store(root) / run_id
    if not directory.is_dir() or directory.is_symlink():
        return failed("No saved review with this run ID in this checkout.")
    metadata = directory / "operation.json"
    flow_id = None
    if metadata.is_symlink():
        raise ValueError("Invalid run metadata.")
    if metadata.exists():
        # The optional record only labels one fixed preset; it cannot select code or inputs.
        if metadata.stat().st_size > 512:
            raise ValueError("Invalid run metadata.")
        operation = json.loads(metadata.read_text(encoding="utf-8"))
        if operation not in (
            {"skill_id": SKILL_ID, "flow_id": None},
            {"skill_id": SKILL_ID, "flow_id": FLOW_ID},
            {"skill_id": SKILL_ID, "flow_id": COMPOSITE_FLOW_ID},
        ):
            raise ValueError("Invalid run metadata.")
        flow_id = operation["flow_id"]
    result = run_review(review_package(root, None), directory, resume=True, announce=False)
    del result["run_dir"]
    result["run_id"] = run_id
    result["resumable"] = True
    if flow_id == COMPOSITE_FLOW_ID:
        stages = [{"skill_id": SKILL_ID, "resumable": True, "report": result}]
        try:
            stages.extend(evaluate(skill["skill_id"], root) for skill in SKILLS)
        except ERRORS:
            return {**failed(), "flow_id": flow_id, "run_id": run_id, "resumable": True, "skills": stages}
        return {
            "status": result["status"],
            "flow_id": flow_id,
            "run_id": run_id,
            "resumable": True,
            "evidence_scope": "Bundled synthetic fixtures only; no native query, pipeline or live exposure verification.",
            "skills": stages,
        }
    if flow_id:
        result["flow_id"] = flow_id
    return result


def execute(name: str, arguments: dict, root: Path = ROOT, *, announce: bool = False) -> dict:
    """Validate exact tool arguments before preparing any state or work."""
    try:
        if name == "cops.list_skills" and not arguments:
            return list_skills()
        if name == "cops.resume" and set(arguments) == {"run_id"}:
            return resume(arguments["run_id"], root)
        key = {"cops.run_skill": "skill_id", "cops.run_flow": "flow_id"}.get(name)
        expected = FLOW_IDS if key == "flow_id" else SKILL_IDS
        if (
            key is None
            or set(arguments) not in ({key}, {key, "inputs"})
            or not isinstance(arguments[key], str)
            or arguments[key] not in expected
            or arguments.get("inputs", {}) != {}
        ):
            return failed("Choose a listed offline skill or flow with empty inputs, or supply one valid run ID.")
        if key == "skill_id" and arguments[key] != SKILL_ID:
            return evaluate(arguments[key], root)
        run_id = prepare(root, flow_id=arguments[key] if key == "flow_id" else None)
        if announce:
            print(f"COPS run ID: {run_id}", file=sys.stderr, flush=True)
        return resume(run_id, root)
    except ERRORS:
        return failed()


def command(args, root: Path = ROOT) -> int:
    if args.command == "list":
        result = execute("cops.list_skills", {}, root)
    elif args.command == "resume":
        result = execute("cops.resume", {"run_id": args.run_id}, root)
    else:
        flow = args.skill_id in FLOW_IDS
        result = execute(
            "cops.run_flow" if flow else "cops.run_skill",
            {"flow_id" if flow else "skill_id": args.skill_id},
            root,
            announce=True,
        )
    if args.json:
        print(json.dumps(result))
    elif args.command == "list":
        for entry in result["skills"]:
            print(f"{entry['skill_id']} | {entry['readiness']} | {entry['description']}")
        for entry in result["flows"]:
            print(f"{entry['flow_id']} (flow) | {entry['readiness']} | {entry['description']}")
    else:
        if result["status"] == "failed":
            print(result["message"])
        elif "skills" in result:
            print(f"{result['flow_id']}: {result['status']}")
            for stage in result["skills"]:
                print(f"{stage['skill_id']}: {stage['report']['status'] if stage['resumable'] else stage['status']}")
            print(result["evidence_scope"])
        elif "report" in result:
            print(f"{result['skill_id']}: {result['status']}")
            print(result["evidence_scope"])
            print(json.dumps(result["report"], indent=2))
        else:
            print(render(result))
        if "run_id" in result:
            print(f"Run ID: {result['run_id']}")
    return 1 if result["status"] == "failed" else 0

"""Inspect synthetic historical handoffs using only local workflow documents."""

import hashlib
import json
from argparse import Namespace

import pytest

from cops.contracts import ContractError
from cops.contracts.validation import workflow_target_checksum
from cops.engagement.cli import command_engagement_handoff
from cops.engagement.historical import inspect_historical_handoff

SKILL = "synthetic-review"
CAPABILITY = "synthetic-specialist"
CONTENT = b"---\nname: synthetic-review\n---\nReview locally supplied evidence.\n"
WHEN = "2026-01-15T00:00:00Z"


@pytest.fixture
def saved_handoff():
    target = {
        "skill_id": SKILL,
        "capability_id": CAPABILITY,
        "implementation": f".agents/skills/{SKILL}/SKILL.md",
        "implementation_digest": "sha256:" + hashlib.sha256(CONTENT).hexdigest(),
    }
    return {
        "schema_version": "cops.specialist-handoff/v1",
        "handoff_id": "hnd-synthetic",
        "engagement_id": "eng-synthetic",
        "action_plan_id": "plan-synthetic",
        "status": "accepted",
        "approval_status": "pending",
        "sender": {"role": "planner", "identifier": "synthetic-planner"},
        "recipient": {"role": "specialist", "specialist_id": CAPABILITY},
        "task": {
            "task_description": "Review artifact",
            "target": "test-artifact",
            "required_capabilities": [],
            "workflow_target": target,
        },
        "material_plan_digest": "sha256:" + "1" * 64,
        "created_at": WHEN,
        "transition_log": [
            {
                "from_status": "proposed",
                "to_status": "accepted",
                "actor": CAPABILITY,
                "timestamp": WHEN,
                "workflow_target_checksum": workflow_target_checksum(target),
            }
        ],
    }


@pytest.fixture
def local_workflow(tmp_path):
    registry = tmp_path / "agents" / "registry.json"
    registry.parent.mkdir()
    registry.write_text(
        json.dumps(
            {
                "specialists": [
                    {
                        "id": CAPABILITY,
                        "display_name": "Synthetic review",
                        "domain": "evidence",
                        "criticality": "low",
                        "interactive_authorization_required": False,
                        "description": "Synthetic review",
                        "primary_plugin": "synthetic",
                        "skills": [SKILL],
                        "tools": [],
                        "contract_file": "contracts/example.json",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    capabilities = tmp_path / "catalog" / "capabilities.json"
    capabilities.parent.mkdir()
    capabilities.write_text(
        json.dumps({"capabilities": [{"id": CAPABILITY, "kind": "specialist"}]}),
        encoding="utf-8",
    )
    skill = tmp_path / ".agents" / "skills" / SKILL / "SKILL.md"
    skill.parent.mkdir(parents=True)
    skill.write_bytes(CONTENT)
    return registry, skill


@pytest.mark.parametrize("status", ["match", "mismatch", "unavailable"])
def test_saved_workflow_compares_against_local_checkout(saved_handoff, local_workflow, status):
    registry, skill = local_workflow
    if status == "mismatch":
        skill.write_bytes(CONTENT + b"Local revision.\n")
    elif status == "unavailable":
        skill.unlink()
    result = inspect_historical_handoff(saved_handoff, registry_path=registry)
    assert result["handoff"] == saved_handoff
    assert result["workflow_verification"]["status"] == status
    if status != "unavailable":
        assert result["workflow_verification"]["local_implementation_digest"] == (
            "sha256:" + hashlib.sha256(skill.read_bytes()).hexdigest()
        )


def test_unbound_handoff_stays_unbound(saved_handoff, local_workflow):
    registry, _ = local_workflow
    saved_handoff["status"] = "proposed"
    saved_handoff["transition_log"].clear()
    result = inspect_historical_handoff(saved_handoff, registry_path=registry)
    assert result["workflow_verification"] == {"status": "unbound"}


@pytest.mark.parametrize("status", ["accepted", "rejected"])
def test_changed_recorded_workflow_fails_accepted_binding(saved_handoff, local_workflow, status):
    registry, _ = local_workflow
    saved_handoff["status"] = status
    saved_handoff["task"]["workflow_target"]["implementation_digest"] = "sha256:" + "2" * 64
    with pytest.raises(ContractError, match="checksum differs"):
        inspect_historical_handoff(saved_handoff, registry_path=registry)


@pytest.mark.parametrize("as_json", [False, True])
def test_retired_workflow_is_displayed_from_saved_handoff(tmp_path, capsys, saved_handoff, as_json):
    record = tmp_path / "saved-handoff.json"
    original = json.dumps(saved_handoff).encode()
    record.write_bytes(original)
    args = Namespace(handoff_command="inspect", handoff=record, json=as_json)
    assert command_engagement_handoff(args, root=tmp_path) == 0
    output = capsys.readouterr().out
    target = saved_handoff["task"]["workflow_target"]
    if as_json:
        result = json.loads(output)
        assert result["handoff"] == saved_handoff
        assert result["workflow_verification"] == {"status": "unavailable"}
    else:
        assert target["implementation"] in output
        assert target["implementation_digest"] in output
        assert "Local workflow comparison unavailable" in output
    assert record.read_bytes() == original

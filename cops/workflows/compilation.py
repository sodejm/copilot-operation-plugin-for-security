"""Pure compilation and input validation for saved workflow playback."""

from __future__ import annotations

from typing import Any

from cops.contracts.models import ActionPlan
from cops.evidence.canonical import digest

from .contracts import WorkflowContractError, WorkflowDefinition, value_matches_type


class WorkflowRuntimeError(RuntimeError):
    """Execution or persisted state could not be trusted."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def compile_action_plan(
    definition: WorkflowDefinition,
    run_id: str,
    stage_id: str,
    resolved_inputs: dict[str, Any],
    created_at: str,
    *,
    attempt: int = 1,
) -> ActionPlan:
    """Compile one stage to the repository's immutable approval-bound plan."""
    stage = definition.stage(stage_id)
    action = stage["action"]
    return _compile_action_plan(
        definition,
        run_id,
        stage_id,
        resolved_inputs,
        created_at,
        attempt=attempt,
        idempotent=action.get("idempotent", False),
    )


def _compile_action_plan(
    definition: WorkflowDefinition,
    run_id: str,
    stage_id: str,
    resolved_inputs: dict[str, Any],
    created_at: str,
    *,
    attempt: int,
    idempotent: bool,
) -> ActionPlan:
    """Compile a plan with an explicit effective idempotence value."""
    action = definition.stage(stage_id)["action"]
    identity = digest(
        {
            "workflow_digest": definition.definition_digest,
            "run_id": run_id,
            "stage_id": stage_id,
            "attempt": attempt,
            "inputs": resolved_inputs,
        }
    )
    operation: dict[str, Any] = {
        "step_id": f"{stage_id}-{attempt}",
        "tool": action["tool"],
        "tool_version": action["tool_version"],
        "action": action["action"],
        "arguments": resolved_inputs,
        "timeout_seconds": action["timeout_seconds"],
        "idempotent": idempotent,
    }
    for key in ("cleanup", "expected_evidence", "side_effects", "egress_policy"):
        if key in action:
            operation[key] = action[key]
    return ActionPlan.create(
        plan_id=f"plan-{identity[:24]}",
        engagement_id=definition.engagement_id,
        scenario_id=definition.scenario_id,
        target=action["target"],
        specialist_id=action["specialist_id"],
        operations=[operation],
        limits=action["limits"],
        credential_references=action.get("credential_references", []),
        created_at=created_at,
        platform_prerequisites=action.get("platform_prerequisites", []),
    )


def _validate_inputs(definition: WorkflowDefinition, inputs: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(inputs, dict) or set(inputs) - set(definition.inputs):
        raise WorkflowContractError("workflow_inputs")
    result: dict[str, Any] = {}
    for name, spec in definition.inputs.items():
        if name in inputs:
            value = inputs[name]
        elif "default" in spec:
            value = spec["default"]
        elif spec.get("required", True):
            raise WorkflowContractError("missing_workflow_input")
        else:
            continue
        if not value_matches_type(value, spec["type"]):
            raise WorkflowContractError("workflow_input_type")
        result[name] = value
    return result


def _topological_order(stage_map: dict[str, dict[str, Any]]) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()

    def visit(stage_id: str) -> None:
        if stage_id in seen:
            return
        for dependency in stage_map[stage_id]["depends_on"]:
            visit(dependency)
        seen.add(stage_id)
        result.append(stage_id)

    for stage_id in stage_map:
        visit(stage_id)
    return result


def _resolve_source(source: str, inputs: dict[str, Any], state: dict[str, Any]) -> Any:
    parts = source.split(".")
    try:
        if parts[:2] == ["workflow", "input"]:
            return inputs[parts[2]]
        return state["stages"][parts[1]]["outputs"][parts[3]]
    except (KeyError, IndexError) as exc:
        code = "missing_bound_input" if parts[:2] == ["workflow", "input"] else "invalid_persisted_output"
        raise WorkflowRuntimeError(code) from exc


def _resolve_bindings(bindings: dict[str, Any], inputs: dict[str, Any], state: dict[str, Any]) -> dict[str, Any]:
    resolved = {
        name: (binding["value"] if "value" in binding else _resolve_source(binding["source"], inputs, state))
        for name, binding in bindings.items()
    }
    if any(not value_matches_type(resolved[name], binding["type"]) for name, binding in bindings.items()):
        raise WorkflowRuntimeError("binding_runtime_type")
    return resolved


def _condition_matches(condition: dict[str, Any] | None, inputs: dict[str, Any], state: dict[str, Any]) -> bool:
    if condition is None:
        return True
    try:
        actual = _resolve_source(condition["source"], inputs, state)
        exists = True
    except WorkflowRuntimeError:
        actual = None
        exists = False
    if condition["operator"] == "exists":
        return exists
    return (actual == condition["value"]) == (condition["operator"] == "eq")

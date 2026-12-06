"""Read saved specialist handoffs and compare their recorded workflow bindings."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from cops.contracts import ContractError
from cops.contracts.models import SpecialistHandoff
from cops.contracts.validation import workflow_target_checksum
from cops.routing.handoff import MissingCapabilityError, _resolve_workflow_target


def inspect_historical_handoff(document: dict[str, Any], *, registry_path: Path) -> dict[str, Any]:
    """Preserve the saved handoff and report its local workflow comparison."""
    handoff = SpecialistHandoff.from_dict(document)
    target = handoff.task.get("workflow_target")
    accepted = [entry for entry in handoff.transition_log if entry.get("to_status") == "accepted"]
    verification = {"status": "unbound"}
    if accepted:
        if (
            target is None
            or not {"implementation", "implementation_digest"} <= target.keys()
            or len(accepted) != 1
            or accepted[0].get("workflow_target_checksum") != workflow_target_checksum(target)
        ):
            raise ContractError(
                "invalid_workflow_target_checksum", "historical handoff workflow target checksum differs"
            )
        try:
            current = _resolve_workflow_target(
                target,
                handoff.recipient["specialist_id"],
                registry_path=registry_path,
            )
        except MissingCapabilityError, OSError, UnicodeError:
            verification = {"status": "unavailable"}
        else:
            verification = {
                "status": "match" if target == current else "mismatch",
                "local_implementation_digest": current["implementation_digest"],
            }
    return {"handoff": handoff.to_dict(), "workflow_verification": verification}

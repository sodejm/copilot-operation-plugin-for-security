"""Decode and validate saved remote-run evidence; no transport or dispatcher."""

from __future__ import annotations

import base64
import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any

from cops.contracts.models import ActionPlan, CleanupReceipt, RunResult
from cops.evidence.canonical import EvidenceError, timestamp

from .endpoints import SSHTransportError

MAX_REMOTE_REDACTED_ARTIFACT_BYTES = 512 * 1024
SSH_AUTHORIZED_RUN_SCHEMA = "cops.remote-authorized-run/v1"
_RECEIPT_FIELDS = {
    "authorization_id",
    "authorization_digest",
    "action_plan_id",
    "plan_digest",
    "engagement_id",
    "worker_identity",
    "target",
}


@dataclass(frozen=True)
class ApprovalConsumptionReceipt:
    """Authority-derived proof of the exact approval consumed for execution."""

    authorization_id: str
    authorization_digest: str
    action_plan_id: str
    plan_digest: str
    engagement_id: str
    worker_identity: str
    target: str


class SSHExecutionError(SSHTransportError):
    """A remote execution message was invalid or not bound to its approval."""


@dataclass(frozen=True)
class RemoteAuthorizedRun:
    """A remote result accompanied by the authority's consumption receipt."""

    result: RunResult
    approval_receipt: ApprovalConsumptionReceipt
    cleanup_receipt: CleanupReceipt | None = None
    redacted_artifacts: Mapping[str, bytes] | None = None

    def to_dict(self) -> dict[str, Any]:
        document = {
            "schema_version": SSH_AUTHORIZED_RUN_SCHEMA,
            "result": self.result.to_dict(),
            "approval_receipt": _receipt_to_dict(self.approval_receipt),
            **({"cleanup_receipt": self.cleanup_receipt.to_dict()} if self.cleanup_receipt else {}),
        }
        if self.redacted_artifacts is not None:
            document["redacted_artifacts"] = {
                path: base64.b64encode(content).decode("ascii") for path, content in self.redacted_artifacts.items()
            }
        return document

    @classmethod
    def from_dict(cls, document: Mapping[str, object]) -> RemoteAuthorizedRun:
        required = {"schema_version", "result", "approval_receipt"}
        if not isinstance(document, Mapping) or not required <= set(document) <= (
            required | {"cleanup_receipt", "redacted_artifacts"}
        ):
            raise SSHExecutionError("remote authorized run fields do not match the required schema")
        if document["schema_version"] != SSH_AUTHORIZED_RUN_SCHEMA:
            raise SSHExecutionError("unsupported remote authorized run schema version")
        result_document = document["result"]
        receipt_document = document["approval_receipt"]
        if not isinstance(result_document, dict) or not isinstance(receipt_document, Mapping):
            raise SSHExecutionError("remote authorized run payload is invalid")
        if set(receipt_document) != _RECEIPT_FIELDS:
            raise SSHExecutionError("remote approval receipt fields do not match the required schema")
        if any(
            not isinstance(receipt_document[field], str) or not receipt_document[field] for field in _RECEIPT_FIELDS
        ):
            raise SSHExecutionError("remote approval receipt contains an invalid field")
        try:
            result = RunResult.from_dict(result_document)
        except Exception as err:
            raise SSHExecutionError("remote run result is invalid") from err
        return cls(
            result=result,
            approval_receipt=ApprovalConsumptionReceipt(
                **{field: receipt_document[field] for field in _RECEIPT_FIELDS}
            ),
            cleanup_receipt=(
                CleanupReceipt.from_dict(document["cleanup_receipt"]) if "cleanup_receipt" in document else None
            ),
            redacted_artifacts=(
                _decode_redacted_artifacts(document["redacted_artifacts"], result)
                if "redacted_artifacts" in document
                else None
            ),
        )


def _decode_redacted_artifacts(document: object, result: RunResult) -> Mapping[str, bytes]:
    if not isinstance(document, dict) or result.offline_research is None:
        raise SSHExecutionError("remote redacted artifacts are invalid")
    manifest = {record["path"]: record for record in result.artifacts}
    if len(manifest) != len(result.artifacts) or set(document) != manifest.keys():
        raise SSHExecutionError("remote redacted artifacts do not match the result manifest")
    artifacts = {}
    remaining = MAX_REMOTE_REDACTED_ARTIFACT_BYTES
    for path, encoded in document.items():
        record = manifest[path]
        size = record.get("size_bytes")
        if (
            type(size) is not int
            or not 0 <= size <= remaining
            or not isinstance(encoded, str)
            or len(encoded) != 4 * ((size + 2) // 3)
        ):
            raise SSHExecutionError("remote redacted artifact size is invalid")
        try:
            content = base64.b64decode(encoded, validate=True)
        except ValueError as err:
            raise SSHExecutionError("remote redacted artifact encoding is invalid") from err
        if len(content) != size or hashlib.sha256(content).hexdigest() != record["sha256"]:
            raise SSHExecutionError("remote redacted artifact does not match the result manifest")
        artifacts[path] = content
        remaining -= size
    return MappingProxyType(artifacts)


def validate_remote_authorized_run(
    authorized_run: RemoteAuthorizedRun,
    *,
    approved_worker_identity: str,
    authorization_id: str,
    action_plan: ActionPlan,
) -> None:
    """Require exact agreement among the request, authority receipt, and result."""
    receipt = authorized_run.approval_receipt
    result = authorized_run.result
    expected_receipt = (
        receipt.authorization_id == authorization_id
        and receipt.action_plan_id == action_plan.plan_id
        and receipt.plan_digest == action_plan.plan_digest
        and receipt.engagement_id == action_plan.engagement_id
        and receipt.worker_identity == approved_worker_identity
        and receipt.target == action_plan.target
    )
    expected_result = (
        result.plan_id == action_plan.plan_id
        and result.engagement_id == action_plan.engagement_id
        and result.worker_identity == approved_worker_identity
        and (result.offline_research is None) == (action_plan.offline_research is None)
    )
    if not expected_receipt or not expected_result:
        raise SSHExecutionError("remote execution result does not match the approved plan and worker")
    if (
        action_plan.offline_research is not None
        and result.status == "success"
        and authorized_run.redacted_artifacts is None
    ):
        raise SSHExecutionError("successful offline research run is missing redacted artifacts")
    cleanup = authorized_run.cleanup_receipt
    if cleanup is not None:
        try:
            cleanup_matches = (
                cleanup.plan_id == action_plan.plan_id
                and cleanup.engagement_id == action_plan.engagement_id
                and cleanup.worker_identity == approved_worker_identity
                and cleanup.status == result.cleanup_status
                and timestamp(cleanup.created_at) <= timestamp(cleanup.completed_at)
                and timestamp(cleanup.completed_at) >= timestamp(result.finished_at)
            )
        except EvidenceError as err:
            raise SSHExecutionError("remote cleanup receipt timestamps are invalid") from err
        if not cleanup_matches:
            raise SSHExecutionError("remote cleanup receipt does not match the result and approved plan")


def _receipt_to_dict(receipt: ApprovalConsumptionReceipt) -> dict[str, str]:
    return {field: getattr(receipt, field) for field in _RECEIPT_FIELDS}

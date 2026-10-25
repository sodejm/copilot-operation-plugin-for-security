"""Operator-provisioned plan references; never an approval issuer."""

from __future__ import annotations

import uuid

from .contracts import OperationError, decode, encode
from .runs import alias, digest


class ControlledBackend:
    """Trusted adapter over the existing attested SSH execution dispatcher.

    Dependency injection is an installation API, never a tool argument. Tests use
    an explicit authority-backed dispatcher; production configuration uses SSH.
    """

    def __init__(self, plans, worker_identity, dispatcher, *, deployment_digest="installation"):
        self.worker_identity = alias(worker_identity)
        self.dispatcher = dispatcher
        self.deployment_digest = deployment_digest
        self._plans = {alias(reference): encode(plan.to_dict()) for reference, plan in plans.items()}

    def plan(self, reference):
        from cops.contracts.models import ActionPlan

        try:
            plan = ActionPlan.from_dict(decode(self._plans[alias(reference)]))
        except KeyError as exc:
            raise OperationError("unknown_plan_reference") from exc
        if plan.status in {"fulfilled", "rejected", "cancelled"}:
            raise OperationError("terminal_plan")
        return plan

    def binding(self, reference):
        plan = self.plan(reference)
        return self._binding(plan, self.worker_identity, self.deployment_digest, self._limits(plan))

    @staticmethod
    def _limits(plan):
        return {"timeout_seconds": float(min(25, plan.limits["max_duration_seconds"])),
                "max_output_bytes": min(65_536, plan.limits["max_output_bytes"])}

    @staticmethod
    def _binding(plan, worker, deployment, limits):
        return digest({"plan": plan.to_dict(), "worker_identity": worker,
                       "deployment_digest": deployment, "execution_limits": limits})

    def preview(self, reference):
        from cops.preview import preview_action_plan

        plan = self.plan(reference)
        return {"plan_ref": reference, "binding_digest": self.binding(reference),
                "worker_identity": self.worker_identity, "plan_digest": plan.plan_digest,
                "preview": preview_action_plan(plan),
                "execution_authorized": False}

    def execute(self, reference, authorization_id, run_id, expected_binding):
        from cops.execution.ssh_execution import RemoteAuthorizedRun, validate_remote_authorized_run

        plan = self.plan(reference)
        worker, dispatcher, deployment = self.worker_identity, self.dispatcher, self.deployment_digest
        limits = self._limits(plan)
        if self._binding(plan, worker, deployment, limits) != expected_binding:
            raise OperationError("run_binding_changed")
        result = dispatcher.execute(
            approved_worker_identity=worker, authorization_id=authorization_id,
            action_plan=plan, **limits,
            request_id=str(uuid.UUID(run_id.removeprefix("run-"))),
        )
        if not isinstance(result, RemoteAuthorizedRun):
            raise OperationError("invalid_remote_result")
        # Production SSHExecutionDispatcher has already authenticated supervisor
        # attestation. Keep the exact binding check at this adapter boundary too.
        validate_remote_authorized_run(result, approved_worker_identity=worker,
                                       authorization_id=authorization_id, action_plan=plan)
        return result

    def query(self, operation, reference, authorization_id, run_id, expected_binding):
        from cops.execution.remote_lifecycle import VerifiedRemoteObservation, payload_binding
        from cops.execution.ssh_execution import RemoteAuthorizedRun, validate_remote_authorized_run

        if operation not in {"status", "cancel"}:
            raise OperationError("invalid_remote_control")
        plan = self.plan(reference)
        worker, dispatcher, deployment = self.worker_identity, self.dispatcher, self.deployment_digest
        limits = self._limits(plan)
        if self._binding(plan, worker, deployment, limits) != expected_binding:
            raise OperationError("run_binding_changed")
        method = getattr(dispatcher, operation, None)
        if method is None:
            raise OperationError("remote_lifecycle_unavailable")
        execution_id = str(uuid.UUID(run_id.removeprefix("run-")))
        observation = method(approved_worker_identity=worker, authorization_id=authorization_id, action_plan=plan,
                             execution_id=execution_id, **limits)
        if not isinstance(observation, VerifiedRemoteObservation) or not observation.is_verified:
            raise OperationError("remote_observation_rejected")
        document = observation.document
        expected = payload_binding(execution_id, authorization_id, plan, document["binding"]["host"], worker,
                                   limits["timeout_seconds"], limits["max_output_bytes"])
        if expected != document["binding"]:
            raise OperationError("remote_observation_rejected")
        if document["authorized_run"] is not None:
            validate_remote_authorized_run(RemoteAuthorizedRun.from_dict(document["authorized_run"]),
                approved_worker_identity=worker, authorization_id=authorization_id, action_plan=plan)
        return observation

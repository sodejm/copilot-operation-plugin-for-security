"""Installation-owned runtime; durable admission is separate from remote effects."""

from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path

from cops.contracts.models import ActionPlan
from cops.execution.filesystem import open_directory_no_symlinks
from cops.execution.ssh_execution import SSHExecutionDispatcher
from cops.execution.ssh_transport import SSHRemoteEndpointInventory, _load_exact_host_pin

from .contracts import OperationError, decode
from .controlled import ControlledBackend
from .runs import TERMINAL, RunStore, alias, digest


def load_configuration(path):
    if path is None:
        raise OperationError("runtime_not_configured")
    descriptor = parent = -1
    try:
        path = Path(path)
        if not path.is_absolute():
            raise OperationError("unsafe_runtime_configuration")
        parent = open_directory_no_symlinks(path.parent)
        descriptor = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise OperationError("unsafe_runtime_configuration")
        with os.fdopen(descriptor, "rb") as stream:
            descriptor = -1
            raw = stream.read(2 * 1024 * 1024 + 1)
        if len(raw) > 2 * 1024 * 1024:
            raise OperationError("invalid_runtime_configuration")
        document = decode(raw)
        if (document.get("schema_version") != "cops.operation-runtime/v1" or set(document) - {
            "schema_version", "state_directory", "installed_root", "controlled"
        }):
            raise OperationError("invalid_runtime_configuration")
        state_dir = Path(document["state_directory"])
        if not state_dir.is_absolute():
            raise OperationError("unsafe_runtime_configuration")
        store = RunStore(state_dir)
        installed_root = Path(document["installed_root"]) if document.get("installed_root") else None
        if installed_root is not None and not installed_root.is_absolute():
            raise OperationError("unsafe_runtime_configuration")
        backend = None
        if "controlled" in document:
            configured = document["controlled"]
            if set(configured) != {"worker_identity", "ssh_inventory", "plans"}:
                raise OperationError("invalid_runtime_configuration")
            inventory_path = Path(configured["ssh_inventory"])
            if not inventory_path.is_absolute():
                raise OperationError("unsafe_runtime_configuration")
            inventory = SSHRemoteEndpointInventory.from_file(inventory_path)
            plans = {alias(reference): ActionPlan.from_dict(item) for reference, item in configured["plans"].items()}
            endpoint = inventory.resolve(configured["worker_identity"])
            pin, _ = _load_exact_host_pin(endpoint)
            deployment = {"configuration": configured, "host": endpoint.host, "port": endpoint.port,
                          "username": endpoint.username, "remote_command": list(endpoint.remote_command),
                          "attestation_key_id": endpoint.attestation_key_id,
                          "attestation_key_digest": hashlib.sha256(endpoint.attestation_key).hexdigest(),
                          "host_pin_digest": hashlib.sha256(pin).hexdigest()}
            backend = ControlledBackend(plans, configured["worker_identity"], SSHExecutionDispatcher(inventory),
                                        deployment_digest=digest(deployment))
        return store, backend, installed_root
    except OSError as exc:
        raise OperationError("unsafe_runtime_configuration") from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        if parent >= 0:
            os.close(parent)


def result_status(result):
    state = result.get("state")
    if state == "approval_required":
        return "approval_required"
    if state == "uncertain":
        return "blocked"
    if state == "running":
        return "partial"
    if state == "failed":
        return "failed"
    if state == "succeeded" and result.get("operation_id") == "cops.controlled.submit":
        remote_status = ((result.get("operation_result") or {}).get("result") or {}).get("status")
        if remote_status != "success":
            return "partial"
    return "succeeded"


def public(record):
    """Stable public response; never expose accepted inputs or lease capabilities."""
    keys = ("schema_version", "run_id", "operation_id", "state", "attempt", "cancellation_requested",
            "authorization_id", "operation_result", "evidence_refs", "recovery_actions", "remote_observation")
    return {key: record[key] for key in keys}


class LocalRuntime:
    def __init__(self, service, run_store, *, controlled=None, installed_root=None):
        self.service, self.store, self.controlled = service, run_store, controlled
        self.installed_root = installed_root or Path(__file__).resolve().parents[2]

    def process(self, identifier, arguments, *, cancelled=None):
        if identifier == "cops.controlled.preview":
            if self.controlled is None:
                raise OperationError("controlled_backend_not_configured")
            return self.controlled.preview(arguments["plan_ref"])
        if self.store is None:
            raise OperationError("runtime_not_configured")
        if identifier.startswith("cops.delegate."):
            from .delegation import process
            return process(self, identifier.removeprefix("cops.delegate."), arguments)
        if identifier == "cops.run.create":
            request = arguments["request"]
            operation_id, _, _, _ = self.service.validate_request(request, require_complete=True)
            if operation_id.startswith(("cops.run.", "cops.controlled.", "cops.delegate.")):
                raise OperationError("invalid_input_or_runtime")
            return public(self.store.create(operation_id=operation_id, request=request,
                          idempotency_key=arguments.get("idempotency_key"),
                          expected_binding=self.service.operation_binding(operation_id)))
        if identifier == "cops.controlled.submit":
            if self.controlled is None:
                raise OperationError("controlled_backend_not_configured")
            reference = arguments["plan_ref"]
            return public(self.store.create(operation_id=identifier, request={"plan_ref": reference},
                          idempotency_key=arguments.get("idempotency_key"), kind="controlled", plan_ref=reference,
                          expected_binding=self.controlled.binding(reference)))
        run_id = alias(arguments["run_id"])
        if identifier == "cops.run.status":
            return public(self.store.get(run_id))
        if identifier == "cops.run.resume":
            return self._resume(run_id, arguments.get("authorization_id"))
        if identifier == "cops.run.recover":
            return public(self.store.recover(run_id))
        if identifier == "cops.run.cancel":
            record = self.store.cancel(run_id)
            if record["controlled"] and record["authorization_id"] and record["state"] not in TERMINAL:
                return self._query(record, "cancel")
            return public(record)
        if identifier == "cops.run.reconcile":
            record = self.store.get(run_id)
            if record["controlled"] and record["authorization_id"] and record["state"] not in TERMINAL:
                return self._query(record, "status")
            return public(record)
        raise OperationError("unknown_operation")

    def _check_binding(self, record):
        if record["controlled"]:
            if self.controlled is None:
                raise OperationError("controlled_backend_not_configured")
            current = self.controlled.binding(record["plan_ref"])
        else:
            current = self.service.operation_binding(record["operation_id"])
        if current != record["expected_binding"]:
            raise OperationError("run_binding_changed")

    def _resume(self, run_id, authorization_id):
        record = self.store.get(run_id)
        if record["state"] in TERMINAL:
            return public(record)
        self._check_binding(record)
        if authorization_id and record["authorization_id"] not in {None, authorization_id}:
            raise OperationError("run_binding_changed")
        if record["state"] == "running":
            record = self.store.recover(run_id)
        retry = False
        if record["state"] == "uncertain":
            try:
                observed = self._query(record, "status")
            except OperationError as exc:
                if exc.code in {"remote_lifecycle_unavailable", "remote_observation_rejected", "remote_ledger_changed"}:
                    return public(self.store.get(run_id))
                raise
            if observed["state"] in TERMINAL:
                return observed
            record = self.store.get(run_id)
            observation = (record["remote_observation"] or {}).get("observation", {})
            # This is an exact retry through the existing one-use worker gate,
            # not a conclusion that not-found proves the absence of effects.
            retry = (record["remote_error"] is None and observation.get("state") == "not_found"
                     and isinstance(self.controlled.dispatcher, SSHExecutionDispatcher)
                     and not record["cancellation_requested"])
            if not retry:
                return public(record)
        authorization_id = authorization_id or record["authorization_id"]
        if record["controlled"] and not authorization_id:
            return public(record)
        try:
            lease = self.store.claim(run_id, authorization_id=authorization_id, retry=retry)
        except OperationError as exc:
            if exc.code == "run_terminal":
                return public(self.store.get(run_id))
            raise
        try:
            self._check_binding(lease)
            if lease["controlled"]:
                result = self.controlled.execute(lease["plan_ref"], authorization_id, run_id, lease["expected_binding"])
                payload = result.to_dict()
                refs = payload["result"]["evidence_records"]
            else:
                result = self.service.invoke(lease["request"])
                payload, refs = result, []
        except Exception:
            # After claim, dispatch may have crossed a trust boundary. Even a
            # rejected receipt cannot establish failure-before-effect locally.
            return public(self.store.finish(run_id, lease["lease_token"],
                          "uncertain" if lease["controlled"] else "failed"))
        state = "succeeded"
        if not lease["controlled"] and result["status"] != "succeeded":
            state = result["status"] if result["status"] in {"approval_required", "partial"} else "failed"
        return public(self.store.finish(run_id, lease["lease_token"], state, payload, evidence_refs=refs))

    def _query(self, record, operation):
        self._check_binding(record)
        error, observation = None, None
        try:
            observation = self.controlled.query(operation, record["plan_ref"], record["authorization_id"],
                                                record["run_id"], record["expected_binding"]).to_dict()
        except OperationError as exc:
            error = exc.code
        except Exception:
            error = "remote_observation_rejected"
        updated = self.store.observe(record["run_id"], observation, error=error,
                                     expected_authorization=record["authorization_id"])
        if updated["remote_error"]:
            raise OperationError(updated["remote_error"], result=public(updated))
        return public(updated)

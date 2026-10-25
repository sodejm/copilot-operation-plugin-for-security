from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from cops.contracts.models import ActionPlan, RunResult
from cops.execution.authorization import create_execution_authorization
from cops.execution.ssh_execution import RemoteAuthorizedRun
from cops.execution.store import ApprovalStore
from cops.operations.controlled import ControlledBackend
from cops.operations.runs import RunStore
from cops.operations.service import OperationService
from tests.auth_testkit import TestApprovalControl, authorize_test_plan, make_test_authorization_context
from tests.test_operation_runs import call

pytestmark = pytest.mark.skipif(os.name != "posix", reason="private durable state requires POSIX")


def setup(tmp_path, *, interrupt=False):
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    plan = ActionPlan.from_dict(json.loads((root / "cops/contracts/fixtures/valid_action_plan.json").read_text()))
    worker = "worker-lab-01"
    authorization, trust, engagement = authorize_test_plan(plan, worker_identity=worker)
    approval_store = ApprovalStore(tmp_path / "approval/approvals.sqlite3")
    approval_store.store_authorization(authorization)
    control = TestApprovalControl(approval_store, trust, engagement)
    calls = []

    class Dispatcher:
        def execute(self, *, approved_worker_identity, authorization_id, action_plan, **limits):
            receipt = control.consume_authorization(authorization_id, action_plan, approved_worker_identity)
            calls.append(action_plan.plan_digest)
            if interrupt:
                raise RuntimeError("private remote failure")
            document = json.loads((root / "cops/contracts/fixtures/valid_run_result_success.json").read_text())
            document.update(plan_id=action_plan.plan_id, engagement_id=action_plan.engagement_id,
                            worker_identity=approved_worker_identity)
            return RemoteAuthorizedRun(RunResult.from_dict(document), receipt)

    backend = ControlledBackend({"sample-plan": plan}, worker, Dispatcher())
    store = RunStore(tmp_path / "state")
    service = OperationService(run_store=store, controlled_backend=backend)
    return service, store, backend, approval_store, authorization, calls


def test_exact_approval_bound_execution_and_replay(tmp_path):
    service, store, backend, approvals, authorization, calls = setup(tmp_path)
    preview = call(service, "cops.controlled.preview", {"plan_ref": "sample-plan"})
    assert preview["result"]["execution_authorized"] is False
    submitted = call(service, "cops.controlled.submit", {"plan_ref": "sample-plan", "idempotency_key": "a"})
    assert submitted["status"] == "approval_required"
    run_id = submitted["result"]["run_id"]
    assert call(service, "cops.run.resume", {"run_id": run_id})["status"] == "approval_required"
    assert calls == []
    result = call(service, "cops.run.resume", {"run_id": run_id, "authorization_id": authorization.authorization_id})
    assert result["result"]["state"] == "succeeded"
    assert result["result"]["evidence_refs"]
    assert len(calls) == 1
    assert call(service, "cops.run.resume", {"run_id": run_id})["result"] == result["result"]
    another = call(service, "cops.controlled.submit", {"plan_ref": "sample-plan"})["result"]["run_id"]
    replay = call(service, "cops.run.resume", {"run_id": another, "authorization_id": authorization.authorization_id})
    assert replay["error"]["code"] == "authorization_replayed"
    assert len(calls) == 1


def test_preview_needs_no_run_store_and_does_not_echo_arguments(tmp_path):
    service, store, backend, approvals, authorization, calls = setup(tmp_path)
    preview_service = OperationService(controlled_backend=backend)
    preview = call(preview_service, "cops.controlled.preview", {"plan_ref": "sample-plan"})
    assert preview["status"] == "succeeded"
    assert preview["result"]["preview"]["state_written"] is False
    assert "arguments" not in str(preview["result"]["preview"])
    assert calls == []


def test_crash_after_consumption_is_uncertain_not_retried(tmp_path):
    service, store, backend, approvals, authorization, calls = setup(tmp_path, interrupt=True)
    run_id = call(service, "cops.controlled.submit", {"plan_ref": "sample-plan"})["result"]["run_id"]
    result = call(service, "cops.run.resume", {"run_id": run_id, "authorization_id": authorization.authorization_id})
    assert result["result"]["state"] == "uncertain"
    assert "reconcile_worker_effects" in result["result"]["recovery_actions"]
    assert approvals.get_authorization(authorization.authorization_id).status == "consumed"
    assert call(service, "cops.run.recover", {"run_id": run_id})["result"]["state"] == "uncertain"
    assert call(service, "cops.run.resume", {"run_id": run_id})["result"]["state"] == "uncertain"
    assert len(calls) == 1


def test_binding_change_and_untrusted_plan_fields_fail_before_dispatch(tmp_path):
    service, store, backend, approvals, authorization, calls = setup(tmp_path)
    run_id = call(service, "cops.controlled.submit", {"plan_ref": "sample-plan"})["result"]["run_id"]
    backend.deployment_digest = "different installed worker configuration"
    result = call(service, "cops.run.resume", {"run_id": run_id, "authorization_id": authorization.authorization_id})
    assert result["error"]["code"] == "run_binding_changed"
    assert calls == []
    malicious = call(service, "cops.controlled.submit", {"plan_ref": "sample-plan", "action_plan": {"approved": True}})
    assert malicious["status"] == "failed"
    assert approvals.get_authorization(authorization.authorization_id).status == "approved"


@pytest.mark.parametrize("cancel", [False, True])
def test_controlled_lease_recovery_cannot_replay(tmp_path, cancel):
    service, store, backend, approvals, authorization, calls = setup(tmp_path)
    clock = [100.0]
    store.clock = lambda: clock[0]
    run_id = call(service, "cops.controlled.submit", {"plan_ref": "sample-plan"})["result"]["run_id"]
    store.claim(run_id, authorization_id=authorization.authorization_id)
    if cancel:
        store.cancel(run_id)
    clock[0] = 1000
    assert store.recover(run_id)["state"] == "uncertain"
    assert store.get(run_id)["cancellation_requested"] is cancel
    if cancel:
        from cops.operations.contracts import OperationError

        with pytest.raises(OperationError, match="recovery_required"):
            store.claim(run_id, retry=True)
    assert call(service, "cops.run.resume", {"run_id": run_id})["result"]["state"] == "uncertain"
    assert calls == []


def test_verified_result_survives_cancellation(tmp_path):
    service, store, backend, approvals, authorization, calls = setup(tmp_path)
    run_id = call(service, "cops.controlled.submit", {"plan_ref": "sample-plan"})["result"]["run_id"]
    original = backend.execute

    def cancelling(*args):
        store.cancel(run_id)
        return original(*args)

    backend.execute = cancelling
    result = call(service, "cops.run.resume", {"run_id": run_id, "authorization_id": authorization.authorization_id})
    assert result["result"]["state"] == "succeeded"
    assert result["result"]["cancellation_requested"] is True
    assert result["result"]["operation_result"]["approval_receipt"]


def test_expired_signed_authorization_never_dispatches(tmp_path):
    service, store, backend, approvals, authorization, calls = setup(tmp_path)
    plan = backend.plan("sample-plan")
    signer, trust, engagement = make_test_authorization_context(plan)
    now = datetime.now(UTC)
    expired = create_execution_authorization(
        plan, signer=signer, engagement=engagement, worker_identity=backend.worker_identity,
        issued_at=(now - timedelta(hours=2)).isoformat(timespec="seconds").replace("+00:00", "Z"),
        authorized_until_utc=(now - timedelta(hours=1)).isoformat(timespec="seconds").replace("+00:00", "Z"),
    )
    approvals.store_authorization(expired)
    run_id = call(service, "cops.controlled.submit", {"plan_ref": "sample-plan"})["result"]["run_id"]
    result = call(service, "cops.run.resume", {"run_id": run_id, "authorization_id": expired.authorization_id})
    assert result["result"]["state"] == "uncertain"
    assert calls == []
    assert approvals.get_authorization(expired.authorization_id).status == "approved"


def test_wrong_worker_and_mutation_during_admission_fail_closed(tmp_path, monkeypatch):
    service, store, backend, approvals, authorization, calls = setup(tmp_path)
    run_id = call(service, "cops.controlled.submit", {"plan_ref": "sample-plan"})["result"]["run_id"]
    original = store.claim

    def mutate(*args, **kwargs):
        document = original(*args, **kwargs)
        backend.worker_identity = "different-worker"
        return document

    monkeypatch.setattr(store, "claim", mutate)
    result = call(service, "cops.run.resume", {"run_id": run_id, "authorization_id": authorization.authorization_id})
    assert result["result"]["state"] == "uncertain"
    assert calls == []
    assert approvals.get_authorization(authorization.authorization_id).status == "approved"


def test_real_process_exit_after_authority_consumption_stays_uncertain(tmp_path):
    service, store, backend, approvals, authorization, calls = setup(tmp_path)
    clock = [100.0]
    store.clock = lambda: clock[0]
    run_id = call(service, "cops.controlled.submit", {"plan_ref": "sample-plan"})["result"]["run_id"]
    root = Path(__file__).resolve().parents[1]
    code = (
        "import json,os,sys; from pathlib import Path; "
        "from cops.contracts.models import ActionPlan; from cops.execution.store import ApprovalStore; "
        "from cops.operations.runs import RunStore; "
        "from tests.auth_testkit import TestApprovalControl,make_test_authorization_context; "
        "s=RunStore(Path(sys.argv[1]),clock=lambda:100.0); "
        "s.claim(sys.argv[2],authorization_id=sys.argv[4]); "
        "p=ActionPlan.from_dict(json.loads(Path('cops/contracts/fixtures/valid_action_plan.json').read_text())); "
        "_,t,e=make_test_authorization_context(p); "
        "c=TestApprovalControl(ApprovalStore(Path(sys.argv[3])),t,e); "
        "c.consume_authorization(sys.argv[4],p,'worker-lab-01'); os._exit(23)"
    )
    process = subprocess.run([sys.executable, "-B", "-c", code, str(store.path.parent), run_id,
                              str(approvals.db_path), authorization.authorization_id],
                             cwd=root, capture_output=True, timeout=15)
    assert process.returncode == 23, process.stderr
    assert approvals.get_authorization(authorization.authorization_id).status == "consumed"
    clock[0] = 1000
    assert store.recover(run_id)["state"] == "uncertain"
    assert call(service, "cops.run.resume", {"run_id": run_id})["result"]["state"] == "uncertain"
    assert calls == []


def test_dispatch_failures_never_write_private_debug_output(tmp_path, capsys):
    service, store, backend, approvals, authorization, calls = setup(tmp_path, interrupt=True)
    run_id = call(service, "cops.controlled.submit", {"plan_ref": "sample-plan"})["result"]["run_id"]
    result = call(service, "cops.run.resume", {"run_id": run_id, "authorization_id": authorization.authorization_id})
    assert result["result"]["state"] == "uncertain"
    captured = capsys.readouterr()
    assert captured.out == captured.err == ""
    assert "private remote failure" not in str(result)


def test_same_authorization_cannot_move_between_competing_runs(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    service, store, backend, approvals, authorization, calls = setup(tmp_path)
    runs = [call(service, "cops.controlled.submit", {"plan_ref": "sample-plan", "idempotency_key": key})["result"]["run_id"]
            for key in ("one", "two")]
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda run_id: call(service, "cops.run.resume", {
            "run_id": run_id, "authorization_id": authorization.authorization_id,
        }), runs))
    assert sum(result["error"] == {"code": "authorization_replayed"} for result in results) == 1
    assert len(calls) == 1


def test_verified_non_success_preserves_worker_status(tmp_path):
    service, store, backend, approvals, authorization, calls = setup(tmp_path)
    original = backend.dispatcher.execute

    def partial(**arguments):
        executed = original(**arguments)
        document = executed.result.to_dict()
        document.update(status="partial", status_details={"summary": "Bounded collection incomplete", "reason": "fixture limit"})
        return RemoteAuthorizedRun(RunResult.from_dict(document), executed.approval_receipt)

    backend.dispatcher.execute = partial
    run_id = call(service, "cops.controlled.submit", {"plan_ref": "sample-plan"})["result"]["run_id"]
    result = call(service, "cops.run.resume", {"run_id": run_id, "authorization_id": authorization.authorization_id})
    assert result["status"] == "partial"
    assert result["result"]["operation_result"]["result"]["status"] == "partial"
    assert call(service, "cops.run.resume", {"run_id": run_id}) == result
    assert len(calls) == 1


@pytest.mark.parametrize("drift", ["endpoint", "host-pin"])
def test_installation_configuration_pins_remote_deployment_across_restart(tmp_path, monkeypatch, drift):
    from cops.execution.ssh_execution import SSHExecutionDispatcher
    from tests.test_ssh_inventory_dispatch import _inventory_document, _write_inventory

    root = Path(__file__).resolve().parents[1]
    plan = json.loads((root / "cops/contracts/fixtures/valid_action_plan.json").read_text())
    pin = tmp_path / "known_hosts"
    pin.write_text("worker.example.test ssh-ed25519 dGVzdC1ob3N0LWtleQ==\n")
    pin.chmod(0o600)
    inventory = tmp_path / "endpoints.json"
    inventory_document = _inventory_document(pin)
    _write_inventory(inventory, inventory_document)
    configuration = tmp_path / "runtime.json"
    configuration.write_text(json.dumps({"schema_version": "cops.operation-runtime/v1",
        "state_directory": str(tmp_path / "state"), "controlled": {"worker_identity": "worker-lab-01",
        "ssh_inventory": str(inventory), "plans": {"sample-plan": plan}}}))
    configuration.chmod(0o600)

    def forbidden(*args, **kwargs):
        raise AssertionError("configuration drift dispatched remote work")

    monkeypatch.setattr(SSHExecutionDispatcher, "execute", forbidden)
    service = OperationService(runtime_config=configuration)
    preview = call(service, "cops.controlled.preview", {"plan_ref": "sample-plan"})
    assert preview["status"] == "succeeded"
    assert preview["result"]["execution_authorized"] is False
    submitted = call(service, "cops.controlled.submit", {"plan_ref": "sample-plan"})
    assert submitted["status"] == "approval_required"
    if drift == "endpoint":
        inventory_document["workers"][0]["username"] = "different-relay"
        _write_inventory(inventory, inventory_document)
    else:
        pin.write_text("worker.example.test ssh-ed25519 ZGlmZmVyZW50LWhvc3Qta2V5\n")
    restarted = OperationService(runtime_config=configuration)
    rejected = call(restarted, "cops.run.resume", {"run_id": submitted["result"]["run_id"],
                    "authorization_id": "exact-authorization"})
    assert rejected["error"]["code"] == "run_binding_changed"

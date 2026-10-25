from __future__ import annotations

import json
import os
from types import SimpleNamespace

import pytest

from cops.execution import ssh_execution
from cops.execution.remote_lifecycle import QUERY_SCHEMA
from cops.execution.remote_runs import RemoteRunJournal, RemoteRunService
from cops.execution.ssh_transport import SSHRemoteResponse, SSHTransportError
from cops.execution.supervisor_attestation import SupervisorResponseAttestor
from tests.test_controlled_operations import setup
from tests.test_operation_runs import call
from tests.test_ssh_execution import ATTESTATION_KEY, ATTESTATION_KEY_ID

pytestmark = pytest.mark.skipif(os.name != "posix", reason="private journals require POSIX")


def bridge(tmp_path, monkeypatch):
    service, store, backend, approvals, authorization, calls = setup(tmp_path)
    original = backend.dispatcher

    class Worker:
        def execute_plan_with_receipt(self, plan, *, authorization_id, **limits):
            return original.execute(action_plan=plan, authorization_id=authorization_id,
                                    approved_worker_identity=backend.worker_identity)

    remote_dir = tmp_path / "remote"
    remote_dir.mkdir(mode=0o700)
    journal = RemoteRunJournal(remote_dir / "runs.sqlite3")
    journal.acquire_owner()
    journal.start_incarnation()
    state = SimpleNamespace(runtime=RemoteRunService(journal, Worker(), "worker.example.test", backend.worker_identity, "relay"),
                            lose_reply=True, tamper=False, cancel_at_admission=False, cleanup=None)
    attestor = SupervisorResponseAttestor(ATTESTATION_KEY_ID, ATTESTATION_KEY)

    class Transport:
        def __init__(self, *_args, **_kwargs):
            pass

        def request(self, worker, payload, *, request_id):
            request = {"protocol": "cops.remote-worker/v1", "request_id": request_id,
                       "expected_host": "worker.example.test", "expected_worker_id": worker, "payload": payload}
            control = payload["schema_version"] == QUERY_SCHEMA
            if not control and state.cancel_at_admission:
                original_begin = state.runtime.journal.begin

                def cancelled_begin(execution_id):
                    from cops.execution.remote_runs import execution_binding
                    state.runtime.journal.observe(execution_binding(request), "relay", cancel=True)
                    return original_begin(execution_id)

                state.runtime.journal.begin = cancelled_begin
            response = state.runtime.control(request, cleanup=state.cleanup) if control else state.runtime.execute(request)
            if not control and state.lose_reply:
                raise SSHTransportError("synthetic response lost after durable completion")
            signed = json.loads(attestor.attest(json.dumps(request).encode() + b"\n", json.dumps(response).encode() + b"\n"))
            if control and state.tamper:
                signed["payload"]["observation"]["revision"] += 1
            return SSHRemoteResponse(request_id, signed["host"], worker, signed["payload"])

    monkeypatch.setattr(ssh_execution, "SSHRemoteDispatcher", Transport)
    endpoint = SimpleNamespace(host="worker.example.test", attestation_key_id=ATTESTATION_KEY_ID, attestation_key=ATTESTATION_KEY)
    inventory = SimpleNamespace(resolve=lambda worker: endpoint)
    backend.dispatcher = ssh_execution.SSHExecutionDispatcher(inventory)
    return service, store, backend, approvals, authorization, calls, state


def test_authenticated_reconciliation_closes_lost_reply_without_reexecution(tmp_path, monkeypatch):
    service, store, backend, approvals, authorization, calls, state = bridge(tmp_path, monkeypatch)
    run_id = call(service, "cops.controlled.submit", {"plan_ref": "sample-plan"})["result"]["run_id"]
    interrupted = call(service, "cops.run.resume", {"run_id": run_id, "authorization_id": authorization.authorization_id})
    assert interrupted["result"]["state"] == "uncertain"
    assert approvals.get_authorization(authorization.authorization_id).status == "consumed"
    state.cleanup = {"status": "completed", "receipt_digest": "a" * 64, "sequence": 1}
    reconciled = call(service, "cops.run.reconcile", {"run_id": run_id})
    assert reconciled["result"]["state"] == "succeeded"
    assert reconciled["result"]["remote_observation"]["attestation"]["mac"]
    assert len(calls) == 1


def test_not_found_and_changed_remote_store_never_resolve(tmp_path, monkeypatch):
    service, store, backend, approvals, authorization, calls, state = bridge(tmp_path, monkeypatch)
    run_id = call(service, "cops.controlled.submit", {"plan_ref": "sample-plan"})["result"]["run_id"]
    store.claim(run_id, authorization_id=authorization.authorization_id)
    store.clock = lambda: 10**12
    store.recover(run_id)
    missing = call(service, "cops.run.reconcile", {"run_id": run_id})
    assert missing["result"]["state"] == "uncertain"
    assert missing["result"]["remote_observation"]["observation"]["state"] == "not_found"
    another = tmp_path / "replacement"
    another.mkdir(mode=0o700)
    state.runtime = RemoteRunService(RemoteRunJournal(another / "runs.sqlite3"), state.runtime.worker,
                                     "worker.example.test", backend.worker_identity, "relay")
    rejected = call(service, "cops.run.reconcile", {"run_id": run_id})
    assert rejected["error"]["code"] == "remote_ledger_changed"
    assert store.get(run_id)["state"] == "uncertain"
    assert calls == []
    state.lose_reply = False
    assert call(service, "cops.run.resume", {"run_id": run_id})["result"]["state"] == "uncertain"
    assert calls == []
    assert approvals.get_authorization(authorization.authorization_id).status == "approved"


def test_exact_retry_after_predispatch_loss_uses_original_authority(tmp_path, monkeypatch):
    service, store, backend, approvals, authorization, calls, state = bridge(tmp_path, monkeypatch)
    run_id = call(service, "cops.controlled.submit", {"plan_ref": "sample-plan"})["result"]["run_id"]
    store.claim(run_id, authorization_id=authorization.authorization_id)
    store.clock = lambda: 10**12
    store.recover(run_id)
    missing = call(service, "cops.run.reconcile", {"run_id": run_id})
    assert missing["result"]["state"] == "uncertain"
    assert calls == []
    substituted = call(service, "cops.run.resume", {"run_id": run_id, "authorization_id": "different-authorization"})
    assert substituted["error"]["code"] == "run_binding_changed"
    assert calls == []
    state.lose_reply = False
    retried = call(service, "cops.run.resume", {"run_id": run_id})
    assert retried["result"]["state"] == "succeeded"
    assert retried["result"]["authorization_id"] == authorization.authorization_id
    assert retried["result"]["attempt"] == 2
    assert len(calls) == 1
    assert approvals.get_authorization(authorization.authorization_id).status == "consumed"


@pytest.mark.parametrize("prior_observation", [False, True])
def test_lost_reply_and_replaced_journal_cannot_duplicate_or_resolve(tmp_path, monkeypatch, prior_observation):
    service, store, backend, approvals, authorization, calls, state = bridge(tmp_path, monkeypatch)
    run_id = call(service, "cops.controlled.submit", {"plan_ref": "sample-plan"})["result"]["run_id"]
    if prior_observation:
        store.claim(run_id, authorization_id=authorization.authorization_id)
        store.clock = lambda: 10**12
        store.recover(run_id)
        assert call(service, "cops.run.reconcile", {"run_id": run_id})["result"]["state"] == "uncertain"
    assert call(service, "cops.run.resume", {"run_id": run_id,
                "authorization_id": authorization.authorization_id})["result"]["state"] == "uncertain"
    assert approvals.get_authorization(authorization.authorization_id).status == "consumed"
    replacement = tmp_path / "replacement"
    replacement.mkdir(mode=0o700)
    state.runtime = RemoteRunService(RemoteRunJournal(replacement / "runs.sqlite3"), state.runtime.worker,
                                    "worker.example.test", backend.worker_identity, "relay")
    state.lose_reply = False
    missing = call(service, "cops.run.reconcile", {"run_id": run_id})
    assert missing["result"]["state"] == "uncertain"
    assert missing["result"]["remote_observation"]["observation"]["state"] == "not_found"
    if prior_observation:
        assert missing["error"]["code"] == "remote_ledger_changed"
    retried = call(service, "cops.run.resume", {"run_id": run_id})
    assert retried["result"]["state"] == "uncertain"
    assert len(calls) == 1
    assert call(service, "cops.run.resume", {"run_id": run_id})["result"]["state"] == "uncertain"
    assert len(calls) == 1


def test_invalid_observation_never_clears_uncertainty(tmp_path, monkeypatch):
    service, store, backend, approvals, authorization, calls, state = bridge(tmp_path, monkeypatch)
    run_id = call(service, "cops.controlled.submit", {"plan_ref": "sample-plan"})["result"]["run_id"]
    call(service, "cops.run.resume", {"run_id": run_id, "authorization_id": authorization.authorization_id})
    state.tamper = True
    rejected = call(service, "cops.run.reconcile", {"run_id": run_id})
    assert rejected["status"] == "blocked"
    assert rejected["result"]["state"] == "uncertain"
    assert store.get(run_id)["remote_observation"] is None
    assert len(calls) == 1
    supplied_receipt = call(service, "cops.run.reconcile", {"run_id": run_id, "resolved": True})
    assert supplied_receipt["status"] == "failed"


def test_cancel_before_worker_dispatch_is_authenticated_not_an_override(tmp_path, monkeypatch):
    service, store, backend, approvals, authorization, calls, state = bridge(tmp_path, monkeypatch)
    state.cancel_at_admission = True
    run_id = call(service, "cops.controlled.submit", {"plan_ref": "sample-plan"})["result"]["run_id"]
    call(service, "cops.run.resume", {"run_id": run_id, "authorization_id": authorization.authorization_id})
    result = call(service, "cops.run.reconcile", {"run_id": run_id})
    assert result["result"]["state"] == "cancelled"
    assert result["result"]["remote_observation"]["observation"]["dispatch_started"] is False
    assert calls == []
    assert approvals.get_authorization(authorization.authorization_id).status == "approved"


def test_cancel_before_delayed_admission_is_authenticated_and_blocks_dispatch(tmp_path, monkeypatch):
    import uuid

    from cops.execution.remote_lifecycle import payload_binding
    from cops.execution.remote_runs import RemoteRunError

    service, store, backend, approvals, authorization, calls, state = bridge(tmp_path, monkeypatch)
    run_id = call(service, "cops.controlled.submit", {"plan_ref": "sample-plan"})["result"]["run_id"]
    store.claim(run_id, authorization_id=authorization.authorization_id)
    result = call(service, "cops.run.cancel", {"run_id": run_id})
    assert result["result"]["state"] == "cancelled"
    assert result["result"]["remote_observation"]["attestation"]["mac"]
    plan = backend.plan("sample-plan")
    binding = payload_binding(str(uuid.UUID(run_id.removeprefix("run-"))), authorization.authorization_id,
                              plan, state.runtime.host, backend.worker_identity,
                              min(25, plan.limits["max_duration_seconds"]), min(65536, plan.limits["max_output_bytes"]))
    with pytest.raises(RemoteRunError, match="remote_execution_not_repeatable"):
        state.runtime.journal.admit(binding, "relay")
    assert call(service, "cops.run.resume", {"run_id": run_id})["result"]["state"] == "cancelled"
    assert calls == []
    assert approvals.get_authorization(authorization.authorization_id).status == "approved"


@pytest.mark.parametrize("prior_cancelled", [False, True])
def test_replaced_store_tombstone_cannot_cancel_historical_effects(tmp_path, monkeypatch, prior_cancelled):
    service, store, backend, approvals, authorization, calls, state = bridge(tmp_path, monkeypatch)
    run_id = call(service, "cops.controlled.submit", {"plan_ref": "sample-plan"})["result"]["run_id"]
    store.claim(run_id, authorization_id=authorization.authorization_id)
    if prior_cancelled:
        assert call(service, "cops.run.cancel", {"run_id": run_id})["result"]["state"] == "cancelled"
    else:
        assert call(service, "cops.run.reconcile", {"run_id": run_id})["result"]["state"] == "uncertain"
    prior = store.get(run_id)["remote_observation"]
    replacement = tmp_path / "replacement"
    replacement.mkdir(mode=0o700)
    state.runtime = RemoteRunService(RemoteRunJournal(replacement / "runs.sqlite3"), state.runtime.worker,
                                     "worker.example.test", backend.worker_identity, "relay")
    store.cancel(run_id)
    observed = backend.query("cancel", "sample-plan", authorization.authorization_id, run_id,
                             store.get(run_id)["expected_binding"]).to_dict()
    assert observed["observation"]["state"] == "cancelled"
    record = store.observe(run_id, observed, expected_authorization=authorization.authorization_id)
    assert record["state"] == "uncertain"
    assert record["remote_error"] == "remote_ledger_changed"
    assert record["remote_observation"] == prior
    state.lose_reply = False
    assert call(service, "cops.run.resume", {"run_id": run_id})["result"]["state"] == "uncertain"
    assert calls == []


def test_older_worker_unavailable_retains_intent_and_uncertainty(tmp_path):
    service, store, backend, approvals, authorization, calls = setup(tmp_path, interrupt=True)
    run_id = call(service, "cops.controlled.submit", {"plan_ref": "sample-plan"})["result"]["run_id"]
    call(service, "cops.run.resume", {"run_id": run_id, "authorization_id": authorization.authorization_id})
    result = call(service, "cops.run.cancel", {"run_id": run_id})
    assert result["status"] == "blocked"
    assert result["result"]["cancellation_requested"] is True
    assert result["result"]["state"] == "uncertain"
    assert result["error"]["code"] == "remote_lifecycle_unavailable"
    assert len(calls) == 1


def test_authenticated_stale_revision_and_interrupted_state_cannot_resolve(tmp_path, monkeypatch):
    import uuid

    from cops.execution.remote_lifecycle import payload_binding

    service, store, backend, approvals, authorization, calls, state = bridge(tmp_path, monkeypatch)
    run_id = call(service, "cops.controlled.submit", {"plan_ref": "sample-plan"})["result"]["run_id"]
    store.claim(run_id, authorization_id=authorization.authorization_id)
    store.clock = lambda: 10**12
    store.recover(run_id)
    plan = backend.plan("sample-plan")
    execution_id = str(uuid.UUID(run_id.removeprefix("run-")))
    binding = payload_binding(execution_id, authorization.authorization_id, plan, state.runtime.host,
                              backend.worker_identity, min(25, plan.limits["max_duration_seconds"]),
                              min(65536, plan.limits["max_output_bytes"]))
    state.runtime.journal.admit(binding, "relay")
    state.runtime.journal.begin(execution_id)
    running = call(service, "cops.run.reconcile", {"run_id": run_id})
    assert running["result"]["state"] == "uncertain"
    prior = running["result"]["remote_observation"]
    original_control = state.runtime.control

    def stale(*args, **kwargs):
        response = original_control(*args, **kwargs)
        response["payload"].update(state="not_found", revision=0, dispatch_started=False)
        return response

    monkeypatch.setattr(state.runtime, "control", stale)
    rejected = call(service, "cops.run.reconcile", {"run_id": run_id})
    assert rejected["error"]["code"] == "remote_observation_rejected"
    assert store.get(run_id)["remote_observation"] == prior
    assert call(service, "cops.run.resume", {"run_id": run_id})["result"]["state"] == "uncertain"
    monkeypatch.setattr(state.runtime, "control", original_control)
    state.runtime.journal.interrupted(execution_id)
    cancelled = call(service, "cops.run.cancel", {"run_id": run_id})
    assert cancelled["result"]["state"] == "uncertain"
    assert cancelled["result"]["cancellation_requested"] is True
    assert cancelled["result"]["remote_observation"]["observation"]["state"] == "interrupted"
    assert calls == []


def test_exact_retry_rejects_changed_execution_limits(tmp_path, monkeypatch):
    service, store, backend, approvals, authorization, calls, state = bridge(tmp_path, monkeypatch)
    run_id = call(service, "cops.controlled.submit", {"plan_ref": "sample-plan"})["result"]["run_id"]
    store.claim(run_id, authorization_id=authorization.authorization_id)
    store.clock = lambda: 10**12
    store.recover(run_id)
    assert call(service, "cops.run.reconcile", {"run_id": run_id})["result"]["state"] == "uncertain"
    monkeypatch.setattr(backend, "_limits", lambda plan: {"timeout_seconds": 1.0, "max_output_bytes": 1024})
    rejected = call(service, "cops.run.resume", {"run_id": run_id})
    assert rejected["error"]["code"] == "run_binding_changed"
    assert store.get(run_id)["state"] == "uncertain"
    assert approvals.get_authorization(authorization.authorization_id).status == "approved"
    assert calls == []

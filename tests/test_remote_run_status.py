from __future__ import annotations

import io
import json
import os
import uuid

import pytest

from cops.execution.remote_lifecycle import make_query, verify_observation
from cops.execution.remote_runs import RemoteRunError, RemoteRunJournal, RemoteRunService, execution_binding
from cops.execution.supervisor_attestation import SupervisorResponseAttestor
from cops.remote_worker import SSHRemoteExecutionReceiver
from tests.test_ssh_execution import ATTESTATION_KEY, ATTESTATION_KEY_ID, _envelope, _FakeWorker, _plan

pytestmark = pytest.mark.skipif(os.name != "posix", reason="protected remote journal requires POSIX")


def service(tmp_path, worker=None):
    journal = RemoteRunJournal(tmp_path / "remote.sqlite3")
    journal.acquire_owner()
    journal.start_incarnation()
    return RemoteRunService(journal, worker or _FakeWorker(), "worker.example.test", "worker-lab-01", "relay-1")


def execute(runtime, envelope):
    receiver = SSHRemoteExecutionReceiver("worker.example.test", "worker-lab-01", runtime.worker, lifecycle=runtime)
    output = io.BytesIO()
    receiver.serve_one(io.BytesIO(json.dumps(envelope).encode() + b"\n"), output)
    return json.loads(output.getvalue())


def test_lost_reply_is_retrievable_without_second_execution(tmp_path):
    runtime = service(tmp_path)
    envelope = _envelope(_plan())
    first = execute(runtime, envelope)
    assert execute(runtime, envelope)["payload"] == first["payload"]
    assert len(runtime.worker.calls) == 1
    binding = execution_binding(envelope)
    query = make_query(binding, "status", host="worker.example.test", worker="worker-lab-01")
    observation = runtime.control(query)
    assert observation["payload"]["state"] == "completed"
    assert observation["payload"]["authorized_run"] == first["payload"]


def test_query_attestation_is_fresh_and_binding_checked(tmp_path):
    runtime = service(tmp_path)
    envelope = _envelope(_plan())
    execute(runtime, envelope)
    query = make_query(execution_binding(envelope), "status", host=runtime.host, worker=runtime.worker_identity)
    response = runtime.control(query)
    attestor = SupervisorResponseAttestor(ATTESTATION_KEY_ID, ATTESTATION_KEY)
    signed = json.loads(attestor.attest(json.dumps(query).encode() + b"\n", json.dumps(response).encode() + b"\n"))
    verified = verify_observation(signed["payload"], query, key_id=ATTESTATION_KEY_ID, key=ATTESTATION_KEY)
    assert verified.is_verified
    changed = json.loads(json.dumps(signed["payload"]))
    changed["observation"]["state"] = "not_found"
    with pytest.raises(ValueError):
        verify_observation(changed, query, key_id=ATTESTATION_KEY_ID, key=ATTESTATION_KEY)
    fresh = make_query(execution_binding(envelope), "status", host=runtime.host, worker=runtime.worker_identity)
    with pytest.raises(ValueError):
        verify_observation(signed["payload"], fresh, key_id=ATTESTATION_KEY_ID, key=ATTESTATION_KEY)


def test_restart_does_not_replay_and_changed_binding_is_denied(tmp_path):
    runtime = service(tmp_path)
    envelope = _envelope(_plan())
    binding = execution_binding(envelope)
    runtime.journal.admit(binding, "relay-1")
    runtime.journal.begin(binding["execution_id"])
    original_store = runtime.journal.store_id
    runtime.journal.close_owner()
    reopened = RemoteRunJournal(tmp_path / "remote.sqlite3")
    reopened.acquire_owner()
    reopened.start_incarnation()
    assert reopened.store_id == original_store
    assert reopened.observe(binding, "relay-1")["state"] == "interrupted"
    with pytest.raises(RemoteRunError):
        reopened.admit(dict(binding, execution_digest="f" * 64), "relay-1")
    with pytest.raises(RemoteRunError):
        reopened.observe(binding, "wrong-principal")
    reopened.close_owner()


def test_not_found_and_duplicate_authorization_cannot_dispatch(tmp_path):
    runtime = service(tmp_path)
    envelope = _envelope(_plan())
    binding = execution_binding(envelope)
    assert runtime.journal.observe(binding, "relay-1")["state"] == "not_found"
    with runtime.journal._transaction() as connection:
        assert connection.execute("SELECT count(*) FROM remote_runs").fetchone()[0] == 0
    execute(runtime, envelope)
    another = dict(envelope, request_id=str(uuid.uuid4()))
    with pytest.raises(RemoteRunError):
        execute(runtime, another)
    assert len(runtime.worker.calls) == 1


def test_control_only_service_never_inherits_an_execution_worker(tmp_path):
    runtime = service(tmp_path)
    control_only = RemoteRunService(runtime.journal, None, runtime.host, runtime.worker_identity, runtime.principal)
    envelope = _envelope(_plan())
    with pytest.raises(RemoteRunError, match="control_service_cannot_execute"):
        control_only.execute(envelope)
    assert control_only.worker is None
    assert runtime.worker.calls == []
    assert runtime.journal.observe(execution_binding(envelope), runtime.principal)["state"] == "not_found"

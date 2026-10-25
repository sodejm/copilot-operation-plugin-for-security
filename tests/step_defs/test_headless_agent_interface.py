import os

import pytest
from pytest_bdd import given, scenarios, then, when

from cops.operations.service import OperationService

scenarios("../../specs/features/headless_agent_interface.feature")


@given("a task to inspect a supplied sample", target_fixture="work")
def work():
    return {"task": "Inspect a supplied synthetic sample"}


def invoke(operation, arguments):
    return OperationService().invoke({"schema_version": "cops.operation-request/v1",
                                      "operation_id": operation, "arguments": arguments})


@when("the harness creates an exploratory work request", target_fixture="result")
def create(work):
    return invoke("cops.work.request", work)


@then("the request succeeds without an Engagement or ActionPlan")
def lightweight(result):
    assert result["status"] == "succeeded"
    assert result["result"]["execution_authorized"] is False
    assert "engagement" not in result["result"]["request"]


@when("the harness proposes controlled execution", target_fixture="result")
def escalate(work):
    return invoke("cops.work.escalate", {"request": work, "action": "Execute in an approved lab"})


@then("separate exact-plan approval is required and authority remains absent")
def no_authority(result):
    assert result["status"] == "approval_required"
    assert result["result"]["proposal"]["authority"] == "none"
    assert result["result"]["execution_authorized"] is False


@when("the harness supplies a host output path to the tool", target_fixture="result")
def path(work):
    return invoke("cops.work.request", dict(work, output="/private/path-marker"))


@then("the invocation fails without echoing the supplied path")
def no_echo(result):
    assert result["status"] == "failed"
    assert "path-marker" not in str(result)


@given("a private local operation runtime", target_fixture="runtime_service")
def private_runtime(tmp_path):
    if os.name != "posix":
        pytest.skip("private durable state requires POSIX")
    from cops.operations.runs import RunStore

    return OperationService(run_store=RunStore(tmp_path / "private"))


@when("the harness durably accepts a sample task", target_fixture="accepted")
def accept_task(runtime_service):
    return runtime_service.invoke({"schema_version": "cops.operation-request/v1", "operation_id": "cops.run.create",
                                   "arguments": {"request": {"schema_version": "cops.operation-request/v1",
                                                 "operation_id": "cops.work.request", "arguments": {"task": "sample"}}}})


@then("the task is queued without execution")
def queued(accepted):
    assert accepted["result"]["state"] == "queued"
    assert accepted["result"]["attempt"] == 0


@when("the harness resumes the accepted sample task", target_fixture="resumed")
def resume(runtime_service, accepted):
    return runtime_service.invoke({"schema_version": "cops.operation-request/v1", "operation_id": "cops.run.resume",
                                   "arguments": {"run_id": accepted["result"]["run_id"]}})


@then("its result is persisted and another resume does not repeat the attempt")
def persisted(runtime_service, accepted, resumed):
    assert resumed["result"]["state"] == "succeeded"
    assert resumed["result"]["attempt"] == 1
    assert resume(runtime_service, accepted)["result"] == resumed["result"]


@when("the harness asks for durable status without runtime configuration", target_fixture="result")
def unconfigured():
    return invoke("cops.run.status", {"run_id": "run-not-present"})


@then("the runtime blocks without creating state")
def configuration_required(result):
    assert result["status"] == "blocked"
    assert result["error"]["code"] == "runtime_not_configured"


@given("an authority-backed remote lifecycle runtime", target_fixture="remote")
def remote_runtime(tmp_path, monkeypatch):
    if os.name != "posix":
        pytest.skip("private remote journals require POSIX")
    from tests.test_operation_runs import call
    from tests.test_remote_reconciliation import bridge

    service, store, backend, approvals, authorization, calls, state = bridge(tmp_path, monkeypatch)
    run_id = call(service, "cops.controlled.submit", {"plan_ref": "sample-plan"})["result"]["run_id"]
    return dict(service=service, store=store, backend=backend, approvals=approvals, authorization=authorization,
                calls=calls, state=state, run_id=run_id)


@when("a controlled attempt expires before remote dispatch")
def predispatch_loss(remote):
    remote["store"].claim(remote["run_id"], authorization_id=remote["authorization"].authorization_id)
    remote["store"].clock = lambda: 10**12
    assert remote["store"].recover(remote["run_id"])["state"] == "uncertain"


@when("a worker reply is lost after authority consumption and its journal is replaced")
def lost_consumed_reply(remote, tmp_path):
    from cops.execution.remote_runs import RemoteRunJournal, RemoteRunService
    from tests.test_operation_runs import call

    result = call(remote["service"], "cops.run.resume", {"run_id": remote["run_id"],
                  "authorization_id": remote["authorization"].authorization_id})
    assert result["result"]["state"] == "uncertain"
    runtime = remote["state"].runtime
    replacement = tmp_path / "replacement"
    replacement.mkdir(mode=0o700)
    remote["state"].runtime = RemoteRunService(RemoteRunJournal(replacement / "runs.sqlite3"), runtime.worker,
                                             runtime.host, runtime.worker_identity, runtime.principal)


@then("authenticated not-found leaves the run uncertain")
def uncertain_absence(remote):
    from tests.test_operation_runs import call

    result = call(remote["service"], "cops.run.reconcile", {"run_id": remote["run_id"]})
    assert result["result"]["state"] == "uncertain"
    assert result["result"]["remote_observation"]["observation"]["state"] == "not_found"


@when("the harness resumes the exact immutable execution", target_fixture="retried")
def exact_retry(remote):
    from tests.test_operation_runs import call

    remote["state"].lose_reply = False
    return call(remote["service"], "cops.run.resume", {"run_id": remote["run_id"]})


@then("one authority consumption permits exactly one effect")
def one_effect(remote, retried):
    assert retried["result"]["state"] == "succeeded"
    assert retried["result"]["authorization_id"] == remote["authorization"].authorization_id
    assert len(remote["calls"]) == 1
    assert remote["approvals"].get_authorization(remote["authorization"].authorization_id).status == "consumed"


@then("consumed authority prevents duplicate effects and uncertainty remains")
def no_duplicate(remote, retried):
    assert retried["result"]["state"] == "uncertain"
    assert len(remote["calls"]) == 1
    assert remote["approvals"].get_authorization(remote["authorization"].authorization_id).status == "consumed"


@when("cancellation reaches the remote journal before delayed admission", target_fixture="cancelled")
def cancel_before_admission(remote):
    from tests.test_operation_runs import call

    remote["store"].claim(remote["run_id"], authorization_id=remote["authorization"].authorization_id)
    return call(remote["service"], "cops.run.cancel", {"run_id": remote["run_id"]})


@then("authenticated cancellation prevents worker dispatch")
def cancelled_without_dispatch(remote, cancelled):
    from cops.execution.remote_runs import RemoteRunError

    record = cancelled["result"]
    assert record["state"] == "cancelled"
    proof = record["remote_observation"]
    assert proof["attestation"]["mac"]
    assert proof["observation"]["cancellation_requested"] is True
    assert proof["observation"]["dispatch_started"] is False
    runtime = remote["state"].runtime
    with pytest.raises(RemoteRunError, match="remote_execution_not_repeatable"):
        runtime.journal.admit(proof["observation"]["binding"], runtime.principal)
    assert remote["calls"] == []


@when("the remote journal is replaced before cancellation")
def replace_before_cancel(remote, tmp_path):
    from cops.execution.remote_runs import RemoteRunJournal, RemoteRunService
    from tests.test_operation_runs import call

    runtime = remote["state"].runtime
    replacement = tmp_path / "replacement"
    replacement.mkdir(mode=0o700)
    remote["state"].runtime = RemoteRunService(RemoteRunJournal(replacement / "runs.sqlite3"), runtime.worker,
                                             runtime.host, runtime.worker_identity, runtime.principal)
    result = call(remote["service"], "cops.run.cancel", {"run_id": remote["run_id"]})
    assert result["error"]["code"] == "remote_ledger_changed"


@then("the run stays uncertain with cancellation intent and cannot retry")
def cancelled_replacement_uncertain(remote):
    from tests.test_operation_runs import call

    result = call(remote["service"], "cops.run.resume", {"run_id": remote["run_id"]})
    assert result["result"]["state"] == "uncertain"
    assert result["result"]["cancellation_requested"] is True
    assert remote["calls"] == []


@when("the running pure attempt is cancelled and its lease expires")
def expire_cancelled_pure(runtime_service, accepted):
    store = runtime_service._runtime().store
    store.clock = lambda: 100.0
    run_id = accepted["result"]["run_id"]
    store.claim(run_id)
    store.cancel(run_id)
    store.clock = lambda: 10**12


@then("recovery cancels the pure attempt without another handler call")
def no_pure_retry(runtime_service, accepted, monkeypatch):
    from tests.test_operation_runs import call

    calls = []

    def forbidden(*args, **kwargs):
        calls.append(True)
        raise AssertionError("cancelled work dispatched")

    monkeypatch.setattr(runtime_service, "_dispatch", forbidden)
    result = call(runtime_service, "cops.run.resume", {"run_id": accepted["result"]["run_id"]})
    assert result["result"]["state"] == "cancelled"
    assert result["result"]["attempt"] == 1
    assert result["result"]["operation_result"] is None
    assert result["result"]["evidence_refs"] == []
    assert calls == []

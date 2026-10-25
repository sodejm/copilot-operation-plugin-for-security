from __future__ import annotations

import json
import multiprocessing
import os
import subprocess
import sys
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from threading import Event
from types import SimpleNamespace

import pytest

from cops.contracts.models import RunResult
from cops.execution.process import cancellation_scope, run_bounded_process
from cops.execution.remote_lifecycle import make_query, verify_observation
from cops.execution.remote_runs import RemoteRunError, RemoteRunJournal, RemoteRunService, execution_binding
from cops.execution.supervisor_attestation import SupervisorResponseAttestor
from tests.test_remote_run_status import execute, service
from tests.test_ssh_execution import (
    ATTESTATION_KEY,
    ATTESTATION_KEY_ID,
    _envelope,
    _FakeWorker,
    _plan,
    _receipt,
    _result,
)

pytestmark = pytest.mark.skipif(os.name != "posix", reason="process groups and journals require POSIX")


def _cancel_after_marker(journal_path, binding, marker):
    deadline = time.monotonic() + 10
    while not Path(marker).exists():
        if time.monotonic() > deadline:
            raise RuntimeError("test process did not start")
        time.sleep(0.01)
    journal = RemoteRunJournal(journal_path)
    runtime = RemoteRunService(journal, None, binding["host"], binding["worker_identity"], "relay-1")
    runtime.control(make_query(binding, "cancel", host=binding["host"], worker=binding["worker_identity"]))


def test_cancel_actual_running_process_and_descendant(tmp_path):
    marker = tmp_path / "started.json"
    envelope = _envelope(_plan())
    binding = execution_binding(envelope)
    script = (
        "import json,os,subprocess,sys,time; "
        "p=subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)']); "
        "open(sys.argv[1],'w').write(json.dumps([os.getpid(),p.pid])); "
        "print('private-output-must-be-suppressed',flush=True); time.sleep(60)"
    )
    captured = []

    class Worker(_FakeWorker):
        def execute_plan_with_receipt(self, plan, **kwargs):
            result = run_bounded_process([sys.executable, "-c", script, str(marker)], cwd=tmp_path,
                                         env=dict(os.environ), timeout_seconds=15, max_output_bytes=4096)
            captured.append(result)
            document = _result(plan).to_dict()
            document.update(status="cancelled", exit_code=130, status_details={
                "summary": "Synthetic process cancellation", "reason": "Control request stopped the process group",
            })
            domain = RunResult.from_dict(document)
            return SimpleNamespace(result=domain, approval_receipt=_receipt(plan))

    runtime = service(tmp_path, Worker())
    child = multiprocessing.get_context("spawn").Process(target=_cancel_after_marker,
        args=(runtime.journal.path, binding, marker))
    child.start()
    try:
        execute(runtime, envelope)
        child.join(timeout=5)
        assert child.exitcode == 0
    finally:
        if child.is_alive():
            child.terminate()
            child.join(timeout=5)
    assert captured[0].cancelled
    assert captured[0].stdout == captured[0].stderr == b""
    assert runtime.journal.observe(binding, "relay-1")["state"] == "completed"
    # A descendant killed with its group can briefly remain a zombie; it must not
    # be a running process. ps is only a deterministic test observation, not a tool.
    for pid in json.loads(marker.read_text()):
        result = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True, timeout=5)
        assert result.returncode != 0 or not result.stdout.strip() or result.stdout.strip().startswith("Z")


def test_prestart_cancellation_never_spawns(monkeypatch, tmp_path):
    def forbidden(*args, **kwargs):
        raise AssertionError("cancelled work spawned a process")
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    with cancellation_scope(lambda: True):
        result = run_bounded_process(["not-executed"], cwd=tmp_path, env={}, timeout_seconds=1, max_output_bytes=64)
    assert result.cancelled
    assert result.returncode == 130


def test_cancel_admitted_but_not_started_and_after_completion(tmp_path):
    runtime = service(tmp_path)
    envelope = _envelope(_plan())
    binding = execution_binding(envelope)
    runtime.journal.admit(binding, "relay-1")
    cancel = make_query(binding, "cancel", host=runtime.host, worker=runtime.worker_identity)
    runtime.control(cancel)
    assert not runtime.journal.begin(binding["execution_id"])
    observed = runtime.control(make_query(binding, "status", host=runtime.host, worker=runtime.worker_identity))
    assert observed["payload"]["state"] == "cancelled"
    assert not observed["payload"]["dispatch_started"]
    assert runtime.worker.calls == []


def test_cancel_before_admission_survives_reopen_and_authenticates(tmp_path):
    runtime = service(tmp_path)
    envelope = _envelope(_plan())
    binding = execution_binding(envelope)
    cancel = make_query(binding, "cancel", host=runtime.host, worker=runtime.worker_identity)
    first = runtime.control(cancel)
    assert first["payload"]["state"] == "cancelled"
    assert first["payload"]["cancellation_requested"] is True
    assert first["payload"]["dispatch_started"] is False
    assert runtime.control(cancel) == first
    attestor = SupervisorResponseAttestor(ATTESTATION_KEY_ID, ATTESTATION_KEY)
    signed = json.loads(attestor.attest(json.dumps(cancel).encode() + b"\n", json.dumps(first).encode() + b"\n"))
    assert verify_observation(signed["payload"], cancel, key_id=ATTESTATION_KEY_ID, key=ATTESTATION_KEY).is_verified
    runtime.journal.close_owner()
    reopened = RemoteRunJournal(runtime.journal.path)
    reopened.start_incarnation()
    assert reopened.observe(binding, runtime.principal)["store_id"] == first["payload"]["store_id"]
    assert reopened.observe(binding, runtime.principal)["state"] == "cancelled"
    runtime.journal = reopened
    with pytest.raises(RemoteRunError, match="remote_execution_not_repeatable"):
        execute(runtime, envelope)
    assert runtime.worker.calls == []
    for changed, principal in ((dict(binding, execution_digest="f" * 64), runtime.principal),
                               (binding, "another-principal")):
        with pytest.raises(RemoteRunError, match="remote_query_binding_mismatch"):
            reopened.observe(changed, principal, cancel=True)
        with pytest.raises(RemoteRunError, match="remote_admission_conflict"):
            reopened.admit(changed, principal)
    assert reopened.observe(binding, runtime.principal)["revision"] == 1
    with pytest.raises(RemoteRunError, match="remote_authorization_reused"):
        reopened.admit(dict(binding, execution_id=str(uuid.uuid4())), runtime.principal)
    with pytest.raises(RemoteRunError, match="remote_authorization_reused"):
        reopened.observe(dict(binding, execution_id=str(uuid.uuid4())), runtime.principal, cancel=True)
    with reopened._transaction() as connection:
        assert connection.execute("SELECT count(*) FROM remote_runs").fetchone()[0] == 1


def test_running_and_completed_cancellation_preserves_truthful_results(tmp_path):
    runtime = service(tmp_path)
    binding = execution_binding(_envelope(_plan()))
    runtime.journal.admit(binding, runtime.principal)
    assert runtime.journal.begin(binding["execution_id"])
    running = runtime.journal.observe(binding, runtime.principal, cancel=True)
    assert running["state"] == "running"
    assert running["dispatch_started"] is running["cancellation_requested"] is True
    assert runtime.journal.observe(binding, runtime.principal, cancel=True) == running
    result = {"synthetic": "completed result remains evidence"}
    runtime.journal.finish(binding["execution_id"], result)
    completed = runtime.journal.observe(binding, runtime.principal, cancel=True)
    assert completed["state"] == "completed"
    assert completed["authorized_run"] == result
    assert completed["dispatch_started"] is completed["cancellation_requested"] is True
    assert runtime.journal.observe(binding, runtime.principal, cancel=True) == completed


@pytest.mark.parametrize("first", ["cancel", "admit"])
def test_cancel_and_admission_serialize_before_begin(tmp_path, monkeypatch, first):
    runtime = service(tmp_path)
    binding = execution_binding(_envelope(_plan()))
    control = RemoteRunJournal(runtime.journal.path)
    winner = control if first == "cancel" else runtime.journal
    contender = runtime.journal if first == "cancel" else control
    locked, competing, release = Event(), Event(), Event()
    original_winner, original_contender = winner._transaction, contender._transaction

    @contextmanager
    def hold_transaction():
        with original_winner() as connection:
            locked.set()
            assert release.wait(10)
            yield connection

    @contextmanager
    def contend_transaction():
        competing.set()
        with original_contender() as connection:
            yield connection

    monkeypatch.setattr(winner, "_transaction", hold_transaction)
    monkeypatch.setattr(contender, "_transaction", contend_transaction)

    def cancel():
        return control.observe(binding, runtime.principal, cancel=True)

    def admit():
        return runtime.journal.admit(binding, runtime.principal)

    with ThreadPoolExecutor(max_workers=2) as pool:
        won = pool.submit(cancel if first == "cancel" else admit)
        try:
            assert locked.wait(10)
            lost = pool.submit(admit if first == "cancel" else cancel)
            assert competing.wait(10)
        finally:
            release.set()
        won.result(timeout=10)
        if first == "cancel":
            with pytest.raises(RemoteRunError, match="remote_execution_not_repeatable"):
                lost.result(timeout=10)
        else:
            assert lost.result(timeout=10)["cancellation_requested"] is True
    monkeypatch.setattr(winner, "_transaction", original_winner)
    monkeypatch.setattr(contender, "_transaction", original_contender)
    if first == "admit":
        assert not runtime.journal.begin(binding["execution_id"])
    observed = control.observe(binding, runtime.principal)
    assert observed["state"] == "cancelled"
    assert observed["dispatch_started"] is False
    assert runtime.worker.calls == []


def test_cancellation_tombstones_obey_capacity_and_status_stays_nonpersistent(tmp_path):
    runtime = service(tmp_path)
    binding = execution_binding(_envelope(_plan()))
    for _ in range(256):
        another = dict(binding, execution_id=str(uuid.uuid4()), authorization_id="auth-" + uuid.uuid4().hex)
        assert runtime.journal.observe(another, runtime.principal, cancel=True)["state"] == "cancelled"
    with pytest.raises(RemoteRunError, match="remote_journal_capacity"):
        runtime.journal.observe(binding, runtime.principal, cancel=True)
    with pytest.raises(RemoteRunError, match="remote_journal_capacity"):
        runtime.journal.admit(binding, runtime.principal)
    missing = runtime.journal.observe(binding, runtime.principal)
    assert missing["state"] == "not_found"
    assert missing["cancellation_requested"] is False
    assert runtime.journal.observe(another, runtime.principal, cancel=True)["state"] == "cancelled"
    with runtime.journal._transaction() as connection:
        assert connection.execute("SELECT count(*) FROM remote_runs").fetchone()[0] == 256

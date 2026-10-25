from __future__ import annotations

import json
import multiprocessing
import os
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from cops.contracts.models import RunResult
from cops.execution.process import cancellation_scope, run_bounded_process
from cops.execution.remote_lifecycle import make_query
from cops.execution.remote_runs import RemoteRunJournal, RemoteRunService, execution_binding
from tests.test_remote_run_status import execute, service
from tests.test_ssh_execution import _envelope, _FakeWorker, _plan, _receipt, _result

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

"""Linux kernel-peer/control-process acceptance, not three-role deployment qualification."""

from __future__ import annotations

import json
import multiprocessing
import os
import socket
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from cops.execution.cleanup import CleanupJournal
from cops.execution.process import cancellation_scope, run_bounded_process
from cops.execution.remote_control import ControlProcess
from cops.execution.remote_lifecycle import make_query, verify_observation
from cops.execution.remote_runs import RemoteRunJournal, execution_binding
from tests.test_ssh_execution import ATTESTATION_KEY, ATTESTATION_KEY_ID, _envelope, _plan

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="requires real Linux SO_PEERCRED")


def _exchange(path, query):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(5)
        connection.connect(str(path))
        connection.sendall(json.dumps(query).encode() + b"\n")
        connection.shutdown(socket.SHUT_WR)
        raw = bytearray()
        while True:
            chunk = connection.recv(65536)
            if not chunk:
                break
            raw.extend(chunk)
            if len(raw) > 1024 * 1024:
                raise RuntimeError("test response overflow")
    response = json.loads(raw)
    return verify_observation(response["payload"], query, key_id=ATTESTATION_KEY_ID, key=ATTESTATION_KEY)


def _controller(path, binding, marker, observed):
    deadline = time.monotonic() + 10
    while not Path(marker).exists():
        if time.monotonic() > deadline:
            raise RuntimeError("fixture execution did not start")
        time.sleep(0.01)
    status = _exchange(path, make_query(binding, "status", host=binding["host"], worker=binding["worker_identity"]))
    assert status.document["state"] == "running"
    cancelled = _exchange(path, make_query(binding, "cancel", host=binding["host"], worker=binding["worker_identity"]))
    assert cancelled.document["cancellation_requested"] is True
    Path(observed).write_text("authenticated-control-during-execution")


def test_control_process_remains_responsive_and_cancels_owned_process(tmp_path):
    # These use the same test UID to exercise actual kernel credentials without
    # provisioning accounts. Production config validation requires distinct UIDs;
    # this fixture is deliberately not represented as full role qualification.
    relay = tmp_path / "relay"
    relay.mkdir()
    relay.chmod(0o2710)
    key_path = tmp_path / "attestation.key"
    key_path.write_text(ATTESTATION_KEY.hex())
    key_path.chmod(0o600)
    config = SimpleNamespace(socket_path=relay / "worker.sock", supervisor_uid=os.geteuid(), supervisor_gid=os.getegid(),
        relay_uid=os.geteuid(), relay_gid=os.getegid(), expected_host="worker.example.test", worker_identity="worker-lab-01",
        attestation_key_id=ATTESTATION_KEY_ID, attestation_key_path=key_path, cleanup_journal_path=tmp_path / "cleanup.sqlite3")
    CleanupJournal(config.cleanup_journal_path)
    journal = RemoteRunJournal(tmp_path / "remote.sqlite3")
    journal.acquire_owner()
    journal.start_incarnation()
    binding = execution_binding(_envelope(_plan()))
    journal.admit(binding, f"relay:{os.geteuid()}:{os.getegid()}")
    journal.begin(binding["execution_id"])
    marker, observed = tmp_path / "started", tmp_path / "observed"
    control = ControlProcess(config, journal.path)
    driver = multiprocessing.get_context("spawn").Process(target=_controller,
        args=(control.path, binding, marker, observed))
    try:
        driver.start()
        with cancellation_scope(lambda: journal.cancelled(binding["execution_id"])):
            result = run_bounded_process([sys.executable, "-c",
                "import pathlib,sys,time; pathlib.Path(sys.argv[1]).write_text('ready'); time.sleep(60)", str(marker)],
                cwd=tmp_path, env=dict(os.environ), timeout_seconds=15, max_output_bytes=1024)
        driver.join(timeout=5)
        assert driver.exitcode == 0
        assert result.cancelled
        assert observed.read_text() == "authenticated-control-during-execution"
        assert control.process.is_alive()
    finally:
        if driver.is_alive():
            driver.terminate()
            driver.join(timeout=3)
        control.close()
        journal.close_owner()
    assert not control.path.exists()

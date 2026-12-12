"""Process-level acceptance for checkout-bound orchestration persistence."""

import hashlib
import json
import subprocess
import sys
import time

import pytest
from pytest_bdd import given, scenarios, then, when

from cops.orchestration_store import RunIntegrityError, RunStore

scenarios("../../specs/features/orchestration_run_store.feature")

PLAN = "a" * 64
SNAPSHOT = "b" * 64
EVIDENCE = b'{ "source": "synthetic", "count": 2 }'


@pytest.fixture
def state(tmp_path):
    return {"tmp": tmp_path}


@given("a private store bound to a checkout snapshot")
def bound_store(state):
    checkout = state["tmp"] / "checkout"
    checkout.mkdir(mode=0o700)
    state.update(checkout=checkout, root=state["tmp"] / "private")
    state["store"] = RunStore(state["root"], checkout, SNAPSHOT)
    state["run"] = state["store"].create_run(PLAN)


@given("a private store with a new run")
def new_run(state):
    bound_store(state)


@given("a private store with one committed handoff")
def one_handoff(state):
    bound_store(state)
    state["run"] = state["store"].append_transition(
        state["run"]["run_id"], 0,
        {"handoff_id": "first", "from_actor": "planner", "to_actor": "reviewer"}, EVIDENCE,
    )


@when("two handoffs with the same evidence are written and the store reopens in a new process")
def restart(state):
    store = state["store"]
    run_id = state["run"]["run_id"]
    for version, handoff_id in enumerate(("first", "second")):
        store.append_transition(
            run_id, version,
            {"handoff_id": handoff_id, "from_actor": "planner", "to_actor": "reviewer"}, EVIDENCE,
        )
    script = """
import json, sys
from cops.orchestration_store import RunStore
print(json.dumps(RunStore(sys.argv[1], sys.argv[2], sys.argv[3]).read_run(sys.argv[4])))
"""
    result = subprocess.run(
        [sys.executable, "-c", script, str(state["root"]), str(state["checkout"]), SNAPSHOT, run_id],
        check=True, capture_output=True, text=True,
    )
    state["reopened"] = json.loads(result.stdout)


@then("the run retains its plan, ordered handoffs, versions, and exact deduplicated evidence")
def retained(state):
    run = state["reopened"]
    digest = hashlib.sha256(EVIDENCE).hexdigest()
    assert run["plan_sha256"] == PLAN
    assert run["snapshot_sha256"] == SNAPSHOT
    assert run["version"] == 2
    assert [value["handoff_id"] for value in run["handoffs"]] == ["first", "second"]
    assert [value["version"] for value in run["history"]] == [1, 2]
    assert [value["evidence_sha256"] for value in run["history"]] == [digest, digest]
    assert run["evidence"] == [{"sha256": digest, "json": EVIDENCE.decode("utf-8")}]


@when("two independent writers append against version zero")
def concurrent_writers(state):
    run_id = state["run"]["run_id"]
    marker = state["tmp"] / "release"
    script = """
import pathlib, sys, time
from cops.orchestration_store import RunConflict, RunStore
store = RunStore(sys.argv[1], sys.argv[2], sys.argv[3])
pathlib.Path(sys.argv[5] + sys.argv[6]).write_text('ready')
deadline = time.monotonic() + 10
while not pathlib.Path(sys.argv[5]).exists():
    if time.monotonic() > deadline:
        raise RuntimeError('barrier timed out')
    time.sleep(0.01)
try:
    store.append_transition(sys.argv[4], 0,
        {'handoff_id': sys.argv[6], 'from_actor': 'a', 'to_actor': 'b'},
        ('{"writer":"' + sys.argv[6] + '"}').encode())
except RunConflict:
    print('conflict')
else:
    print('ok')
"""
    processes = [
        subprocess.Popen(
            [sys.executable, "-c", script, str(state["root"]), str(state["checkout"]), SNAPSHOT,
             run_id, str(marker), writer],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        for writer in ("one", "two")
    ]
    try:
        deadline = time.monotonic() + 10
        while not all((state["tmp"] / ("release" + writer)).exists() for writer in ("one", "two")):
            if time.monotonic() > deadline:
                raise AssertionError("writers did not reach the barrier")
            time.sleep(0.01)
        marker.write_text("go")
        state["outcomes"] = [process.communicate(timeout=15) for process in processes]
        assert all(process.returncode == 0 for process in processes), state["outcomes"]
    finally:
        for process in processes:
            if process.poll() is None:
                process.kill()
                process.wait()


@then("exactly one transition commits and the loser leaves no rows")
def one_winner(state):
    assert sorted(stdout.strip() for stdout, _stderr in state["outcomes"]) == ["conflict", "ok"]
    run = state["store"].read_run(state["run"]["run_id"])
    assert run["version"] == 1
    assert len(run["handoffs"]) == len(run["history"]) == len(run["evidence"]) == 1
    assert run["history"][0]["handoff_id"] == run["handoffs"][0]["handoff_id"]
    assert run["history"][0]["evidence_sha256"] == run["evidence"][0]["sha256"]


@when("another process exits in the middle of a transaction")
def interrupted_write(state):
    run_id = state["run"]["run_id"]
    db_path = state["root"] / state["store"].checkout_key / run_id / "run.sqlite3"
    script = """
import hashlib, os, sqlite3, sys
db = sqlite3.connect(sys.argv[1], isolation_level=None)
db.execute('PRAGMA foreign_keys = ON')
db.execute('BEGIN IMMEDIATE')
raw = b'{"source":"interrupted"}'
digest = hashlib.sha256(raw).hexdigest()
db.execute('INSERT INTO evidence VALUES (?, ?)', (digest, raw))
db.execute('INSERT INTO handoffs VALUES (?, ?, ?, ?)', ('interrupted', 'a', 'b', 2))
db.execute('INSERT INTO history VALUES (?, ?, ?, ?)', (2, 'interrupted', digest, 'recorded'))
db.execute('UPDATE binding SET version = 2')
os._exit(0)
"""
    subprocess.run([sys.executable, "-c", script, str(db_path)], check=True)
    state["after_crash"] = state["store"].read_run(run_id)
    state["retried"] = state["store"].append_transition(
        run_id, 1, {"handoff_id": "retry", "from_actor": "a", "to_actor": "b"}, EVIDENCE,
    )


@then("the committed state survives and a complete retry can commit")
def recovered(state):
    assert state["after_crash"] == state["run"]
    assert state["retried"]["version"] == 2
    assert [item["handoff_id"] for item in state["retried"]["handoffs"]] == ["first", "retry"]
    assert len(state["retried"]["history"]) == 2


@when("the snapshot or physical checkout directory changes")
def drift(state):
    run_id = state["run"]["run_id"]
    with pytest.raises(RunIntegrityError):
        RunStore(state["root"], state["checkout"], "c" * 64).read_run(run_id)
    previous = state["tmp"] / "previous-checkout"
    state["checkout"].rename(previous)
    state["checkout"].mkdir(mode=0o700)
    with pytest.raises(RunIntegrityError):
        state["store"].read_run(run_id)
    state["replacement"] = RunStore(state["root"], state["checkout"], SNAPSHOT)


@then("the saved run cannot be resumed through the changed binding")
def drift_rejected(state):
    with pytest.raises(RunIntegrityError):
        state["replacement"].read_run(state["run"]["run_id"])

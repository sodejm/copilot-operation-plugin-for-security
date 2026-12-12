"""Contract and adversarial tests for the local orchestration store."""

import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, ValidationError
from referencing import Registry, Resource

from cops.catalog import ROOT
from cops.orchestration_store import (
    RunConflict,
    RunIntegrityError,
    RunStore,
    RunStoreError,
    error_response,
    run_response,
)

PLAN = "a" * 64
SNAPSHOT = "b" * 64
EVIDENCE = b'{ "source": "fixture", "value": 1 }'


@pytest.fixture
def store(tmp_path):
    checkout = tmp_path / "checkout"
    checkout.mkdir(mode=0o700)
    return RunStore(tmp_path / "private", checkout, SNAPSHOT)


def _db_path(store, run_id):
    return store.state_root / store.checkout_key / run_id / "run.sqlite3"


def test_versioned_payloads_match_bundled_schemas(store):
    run_schema = json.loads((ROOT / "catalog/schemas/orchestration-run.schema.json").read_text())
    response_schema = json.loads((ROOT / "catalog/schemas/mcp-response.schema.json").read_text())
    Draft202012Validator.check_schema(run_schema)
    Draft202012Validator.check_schema(response_schema)
    registry = Registry().with_resource(run_schema["$id"], Resource.from_contents(run_schema))
    response_validator = Draft202012Validator(response_schema, registry=registry)
    run = store.create_run(PLAN)
    run = store.append_transition(
        run["run_id"], 0, {"handoff_id": "h1", "from_actor": "planner", "to_actor": "reviewer"}, EVIDENCE
    )
    Draft202012Validator(run_schema).validate(run)
    response_validator.validate(run_response(run))
    response_validator.validate(error_response(RunConflict("version conflict")))
    for invalid in (
        {**run, "schema_version": "cops.orchestration-run/v2"},
        {**run, "unexpected": True},
    ):
        with pytest.raises(ValidationError):
            Draft202012Validator(run_schema).validate(invalid)
    for invalid in (
        {**run_response(run), "error": {"code": "conflict", "message": "conflict"}},
        {**error_response(RunConflict("version conflict")), "run": run},
        {**run_response(run), "schema_version": "cops.mcp-response/v2"},
        run_response({**run, "version": -1}),
        run_response({**run, "handoffs": [{"handoff_id": "bad", "from_actor": "a", "to_actor": "b", "grant": True}]}),
    ):
        with pytest.raises(ValidationError):
            response_validator.validate(invalid)


def test_installed_wheel_run_store_and_schemas(tmp_path):
    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        pytest.skip("the private run store requires POSIX no-follow directory access")
    project = Path(__file__).resolve().parents[1]
    wheel_dir = tmp_path / "dist"
    build = subprocess.run(
        [sys.executable, "-m", "build", "--wheel", "--outdir", str(wheel_dir)],
        cwd=project,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert build.returncode == 0, build.stdout + build.stderr
    report = subprocess.run(
        [sys.executable, str(project / "tools/check_offline_wheel.py"), "--wheel-dir", str(wheel_dir)],
        cwd=project,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert report.returncode == 0, report.stdout + report.stderr
    assert json.loads(report.stdout)["orchestration_run_store"] == (
        "installed create, append, reopen and schemas verified"
    )


def test_invalid_ids_and_payloads_leave_storage_unchanged(store):
    with pytest.raises(ValueError):
        store.create_run("not-a-digest")
    run = store.create_run(PLAN)
    original = store.read_run(run["run_id"])
    for run_id in ("../outside", "A" * 32, "0" * 33):
        with pytest.raises(ValueError):
            store.read_run(run_id)
    malformed = (
        b'{"x":1,"x":2}', b'{"x": NaN}', b'{"x": 1e999}', b'{',
        b'\xff', b'{"x":1}' + b' ' * 65536,
        b'[' * 17 + b'0' + b']' * 17,
        b'{"x":' * 17 + b'0' + b'}' * 17,
    )
    for evidence in malformed:
        with pytest.raises(ValueError):
            store.append_transition(
                run["run_id"], 0, {"handoff_id": "h1", "from_actor": "a", "to_actor": "b"}, evidence
            )
    for handoff in (
        {"handoff_id": "h1", "from_actor": "a", "to_actor": "../b"},
        {"handoff_id": "h1", "from_actor": "a"},
        {"handoff_id": "h1", "from_actor": "a", "to_actor": "b", "grant": True},
    ):
        with pytest.raises(ValueError):
            store.append_transition(run["run_id"], 0, handoff, EVIDENCE)
    assert store.read_run(run["run_id"]) == original
    assert len(list(store.state_root.rglob("run.sqlite3"))) == 1


def test_unsafe_storage_is_rejected(store, tmp_path):
    run = store.create_run(PLAN)
    db_path = _db_path(store, run["run_id"])
    assert tmp_path.stat().st_mode & 0o077 == 0
    # The private pytest root contains this deliberately unsafe test file.
    # codeql[py/overly-permissive-file]
    os.chmod(db_path, 0o644)
    with pytest.raises(RunStoreError):
        store.read_run(run["run_id"])
    os.chmod(db_path, 0o600)
    sentinel = tmp_path / "sentinel"
    sentinel.write_text("intact")
    journal = db_path.with_name("run.sqlite3-journal")
    journal.symlink_to(sentinel)
    with pytest.raises(RunStoreError):
        store.read_run(run["run_id"])
    assert sentinel.read_text() == "intact"
    journal.unlink()
    # The private pytest root contains this deliberately unsafe test directory.
    # codeql[py/overly-permissive-file]
    os.chmod(db_path.parent, 0o755)
    with pytest.raises(RunStoreError):
        store.read_run(run["run_id"])
    os.chmod(db_path.parent, 0o700)
    hardlink = tmp_path / "hardlink"
    os.link(db_path, hardlink)
    with pytest.raises(RunStoreError):
        store.read_run(run["run_id"])


def test_corrupt_evidence_and_unknown_database_versions_fail_closed(store):
    run = store.create_run(PLAN)
    run = store.append_transition(
        run["run_id"], 0, {"handoff_id": "h1", "from_actor": "a", "to_actor": "b"}, EVIDENCE
    )
    db_path = _db_path(store, run["run_id"])
    with sqlite3.connect(db_path) as db:
        db.execute("UPDATE evidence SET json_bytes = ?", (b'{"tampered":true}',))
    with pytest.raises(RunIntegrityError):
        store.read_run(run["run_id"])
    with sqlite3.connect(db_path) as db:
        db.execute("PRAGMA user_version = 99")
    with pytest.raises(RunIntegrityError):
        store.read_run(run["run_id"])


def test_sqlite_connection_enforces_integrity_settings(store):
    run = store.create_run(PLAN)
    db_path = _db_path(store, run["run_id"])
    with store._connection(run["run_id"], write=False) as db:
        assert db.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert db.execute("PRAGMA trusted_schema").fetchone()[0] == 0
        assert db.execute("PRAGMA journal_mode").fetchone()[0] == "delete"
        assert db.execute("PRAGMA synchronous").fetchone()[0] == 2
    with store._connection(run["run_id"], write=True) as db:
        db.execute("BEGIN IMMEDIATE")
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("INSERT INTO history(version, handoff_id, evidence_sha256, status) VALUES(1,'missing','" + "0" * 64 + "','recorded')")
        db.rollback()
    assert db_path.is_file()

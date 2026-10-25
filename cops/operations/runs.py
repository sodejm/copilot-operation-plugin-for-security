"""Private transactional local run ledger; locks never span handler execution."""

from __future__ import annotations

import hashlib
import os
import re
import sqlite3
import stat
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

from cops._schema_validation import validate
from cops.evidence.canonical import digest as evidence_digest
from cops.execution.filesystem import open_directory_no_symlinks

from .contracts import MAX_BYTES, OperationError, decode, encode

_ALIAS_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,96}$")
TERMINAL = {"succeeded", "cancelled", "failed"}
RUN_SCHEMA = {
    "type": "object", "additionalProperties": False,
    "required": ["schema_version", "run_id", "operation_id", "request", "request_digest", "binding_digest",
                 "controlled", "state", "attempt", "cancellation_requested", "authorization_id", "lease_token",
                 "lease_until", "operation_result", "evidence_refs", "recovery_actions", "accepted_at", "updated_at"],
    "properties": {
        "schema_version": {"const": "cops.operation-run/v1"},
        "run_id": {"type": "string", "pattern": "^run-[0-9a-f]{32}$"},
        "operation_id": {"type": "string", "maxLength": 96}, "request": {"type": "object"},
        "request_digest": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
        "binding_digest": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
        "expected_binding": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
        "controlled": {"type": "boolean"}, "kind": {"enum": ["pure", "controlled"]},
        "state": {"enum": ["approval_required", "cancelled", "failed", "partial", "queued", "running", "succeeded", "uncertain"]},
        "attempt": {"type": "integer", "minimum": 0}, "cancellation_requested": {"type": "boolean"},
        "authorization_id": {"type": ["string", "null"], "maxLength": 96},
        "lease_token": {"type": ["string", "null"], "maxLength": 32},
        "lease_until": {"type": ["number", "null"]}, "lease_expires_at": {"type": ["number", "null"]},
        "operation_result": {"type": ["object", "null"]}, "error": {"type": ["object", "null"]},
        "evidence_refs": {"type": "array", "maxItems": 4096, "items": {"type": "string", "maxLength": 512}},
        "recovery_actions": {"type": "array", "maxItems": 16, "items": {"type": "string", "maxLength": 96}},
        "accepted_at": {"type": "number"}, "updated_at": {"type": "number"},
        "plan_ref": {"type": ["string", "null"], "maxLength": 96},
        "idempotency_key": {"type": "string", "maxLength": 96}, "metadata": {"type": "object"},
        "remote_observation": {"type": ["object", "null"]}, "remote_error": {"type": ["string", "null"]},
    },
}


def alias(value):
    if not isinstance(value, str) or not _ALIAS_RE.fullmatch(value):
        raise OperationError("invalid_alias")
    return value


def digest(value, **limits):
    return evidence_digest(value, **limits)


class RunStore:
    """One connection per transaction supports competing threads and processes.

    A constructor argument is always a state directory. The database name is
    stable whether or not that directory already exists. State is not protected
    against its own administrator, who can replace files after these checks.
    """

    def __init__(self, path, *, clock=None, lease_seconds=120, max_records=64):
        self.path = Path(path).expanduser().absolute() / "private-run-state"
        self.clock = clock or time.time
        self.lease_seconds, self.max_records = lease_seconds, max_records
        with self._transaction() as connection:
            connection.execute("CREATE TABLE IF NOT EXISTS runs (run_id TEXT PRIMARY KEY, "
                               "document BLOB NOT NULL, checksum TEXT NOT NULL)")
            connection.execute("CREATE TABLE IF NOT EXISTS authorizations (id TEXT PRIMARY KEY, run_id TEXT UNIQUE NOT NULL)")
            connection.execute("CREATE TABLE IF NOT EXISTS delegations (id TEXT PRIMARY KEY, "
                               "document BLOB NOT NULL, checksum TEXT NOT NULL)")

    def _prepare_path(self):
        if os.name != "posix":
            raise OperationError("runtime_not_supported")
        descriptor = -1
        try:
            descriptor = open_directory_no_symlinks(self.path.parent, create=True)
            info = os.fstat(descriptor)
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
                raise OperationError("unsafe_state")
            try:
                fd = os.open(self.path.name, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
                             0o600, dir_fd=descriptor)
            except FileExistsError:
                pass
            else:
                os.close(fd)
            for suffix in ("", "-journal", "-wal", "-shm"):
                try:
                    info = os.stat(self.path.name + suffix, dir_fd=descriptor, follow_symlinks=False)
                except FileNotFoundError:
                    if suffix:
                        continue
                    raise
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                        or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
                    raise OperationError("unsafe_state")
        except OSError as exc:
            raise OperationError("unsafe_state") from exc
        finally:
            if descriptor >= 0:
                os.close(descriptor)

    @contextmanager
    def _transaction(self):
        self._prepare_path()
        connection = sqlite3.connect(str(self.path), timeout=30, isolation_level=None)
        try:
            connection.execute("PRAGMA busy_timeout=30000")
            connection.execute("PRAGMA max_page_count=262144")
            connection.execute("BEGIN IMMEDIATE")
            yield connection
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()

    @staticmethod
    def _decode(row):
        raw, checksum = row
        if hashlib.sha256(raw).hexdigest() != checksum:
            raise OperationError("corrupt_state")
        return decode(raw)

    def _read(self, connection, run_id):
        row = connection.execute("SELECT document, checksum FROM runs WHERE run_id=?", (alias(run_id),)).fetchone()
        if row is None:
            raise OperationError("run_not_found")
        record = self._decode(row)
        validate(record, RUN_SCHEMA)
        return record

    def _write(self, connection, record):
        record["updated_at"] = self.clock()
        validate(record, RUN_SCHEMA)
        raw = encode(record)
        connection.execute("INSERT INTO runs VALUES (?,?,?) ON CONFLICT(run_id) DO UPDATE SET "
                           "document=excluded.document, checksum=excluded.checksum",
                           (record["run_id"], raw, hashlib.sha256(raw).hexdigest()))
        return record

    def get(self, run_id):
        with self._transaction() as connection:
            return self._read(connection, run_id)

    status = get

    def create(self, *, operation_id, request, idempotency_key=None, kind="pure", plan_ref=None,
               expected_binding=None, authorization_id=None, metadata=None):
        if len(encode(request)) > 2 * 1024 * 1024:
            raise OperationError("size_limit")
        comparable = dict(request)
        comparable.pop("request_id", None)
        identity = {"operation_id": operation_id, "request": comparable, "kind": kind,
                    "plan_ref": plan_ref, "binding": expected_binding}
        key = idempotency_key or digest(identity)
        with self._transaction() as connection:
            for row in connection.execute("SELECT document,checksum FROM runs").fetchall():
                record = self._decode(row)
                if record["idempotency_key"] == key:
                    if record["request_digest"] != digest(identity):
                        raise OperationError("idempotency_conflict")
                    return record
            self._capacity(connection)
            record = {"schema_version": "cops.operation-run/v1", "run_id": "run-" + uuid.uuid4().hex,
                      "operation_id": operation_id, "request": request, "request_digest": digest(identity),
                      "idempotency_key": key, "binding_digest": expected_binding, "expected_binding": expected_binding,
                      "kind": kind, "controlled": kind == "controlled", "plan_ref": plan_ref,
                      "state": "approval_required" if kind == "controlled" else "queued", "attempt": 0,
                      "authorization_id": authorization_id, "operation_result": None, "error": None,
                      "evidence_refs": [], "cancellation_requested": False, "recovery_actions": [],
                      "lease_token": None, "lease_expires_at": None, "lease_until": None,
                      "accepted_at": self.clock(), "remote_observation": None, "remote_error": None,
                      "metadata": metadata or {}}
            return self._write(connection, record)

    def _capacity(self, connection):
        count = (connection.execute("SELECT count(*) FROM runs").fetchone()[0]
                 + connection.execute("SELECT count(*) FROM delegations").fetchone()[0])
        if count >= self.max_records:
            raise OperationError("state_capacity_exhausted")

    def _recover(self, connection, record):
        if record["lease_token"] is not None and record["state"] not in TERMINAL:
            if self.clock() < record["lease_expires_at"]:
                raise OperationError("run_busy")
            if record["state"] == "running":
                if record["controlled"]:
                    record["state"] = "uncertain"
                elif record["cancellation_requested"]:
                    record.update(state="cancelled", operation_result=None, evidence_refs=[], recovery_actions=[])
                else:
                    record["state"] = "queued"
            record.update(lease_token=None, lease_expires_at=None, lease_until=None)
            if record["controlled"]:
                record["recovery_actions"] = ["reconcile_worker_effects"]
            self._write(connection, record)
        return record

    def recover(self, run_id):
        with self._transaction() as connection:
            return self._recover(connection, self._read(connection, run_id))

    def claim(self, run_id, *, authorization_id=None, retry=False):
        with self._transaction() as connection:
            record = self._recover(connection, self._read(connection, run_id))
            if record["state"] not in TERMINAL:
                if record["state"] == "uncertain" and (not retry or record["cancellation_requested"]):
                    raise OperationError("recovery_required")
                if authorization_id is not None:
                    alias(authorization_id)
                    if record["authorization_id"] not in {None, authorization_id}:
                        raise OperationError("run_binding_changed")
                    owner = connection.execute("SELECT run_id FROM authorizations WHERE id=?", (authorization_id,)).fetchone()
                    if owner is not None and owner[0] != run_id:
                        raise OperationError("authorization_replayed")
                    connection.execute("INSERT OR IGNORE INTO authorizations VALUES (?,?)", (authorization_id, run_id))
                    record["authorization_id"] = authorization_id
                record.update(state="running", attempt=record["attempt"] + 1, lease_token=uuid.uuid4().hex,
                              lease_expires_at=self.clock() + self.lease_seconds,
                              lease_until=self.clock() + self.lease_seconds)
                return self._write(connection, record)
        # Commit any terminal recovery before rejecting the new claim.
        raise OperationError("run_terminal")

    def finish(self, run_id, lease_token, state, result=None, error=None, evidence_refs=None):
        if result is not None and len(encode(result)) > MAX_BYTES // 2:
            raise OperationError("result_size_limit")
        with self._transaction() as connection:
            record = self._read(connection, run_id)
            # A verified reconciliation may have won the race with delivery.
            if record["state"] in TERMINAL:
                return record
            if not lease_token or record["lease_token"] != lease_token:
                raise OperationError("stale_attempt")
            if not record["controlled"] and record["cancellation_requested"]:
                state, result, evidence_refs = "cancelled", None, []
            record.update(state=state, operation_result=result, error=error, evidence_refs=evidence_refs or [],
                          lease_token=None, lease_expires_at=None, lease_until=None,
                          recovery_actions=["reconcile_worker_effects"] if state == "uncertain" else [])
            return self._write(connection, record)

    def cancel(self, run_id):
        with self._transaction() as connection:
            record = self._read(connection, run_id)
            record["cancellation_requested"] = True
            if record["state"] in {"queued", "approval_required"}:
                record["state"] = "cancelled"
            return self._write(connection, record)

    def observe(self, run_id, observation=None, *, error=None, expected_authorization=None):
        """Apply authenticated provenance monotonically without invalidating a live lease."""
        with self._transaction() as connection:
            record = self._read(connection, run_id)
            if expected_authorization != record["authorization_id"]:
                raise OperationError("run_binding_changed")
            if record["state"] in TERMINAL:
                prior = (record["remote_observation"] or {}).get("observation")
                if (record["state"] == "cancelled" and prior and observation is not None
                        and prior["store_id"] != observation["observation"]["store_id"]):
                    # Cancellation proves no dispatch only in the observed store,
                    # unlike a completed result proving that execution occurred.
                    record["state"] = "uncertain"
                else:
                    return record
            if observation is not None:
                current = observation["observation"]
                prior = (record["remote_observation"] or {}).get("observation")
                if prior:
                    if prior["store_id"] != current["store_id"]:
                        error = "remote_ledger_changed"
                    elif current["revision"] < prior["revision"]:
                        error = "remote_observation_rejected"
                    elif current["revision"] == prior["revision"] and any(
                        current[key] != prior[key] for key in (
                            "state", "dispatch_started", "cancellation_requested", "authorized_run", "binding"
                        )
                    ):
                        error = "remote_observation_rejected"
                if error is None:
                    record["remote_observation"] = observation
                    if current["state"] == "completed":
                        record.update(state="succeeded", operation_result=current["authorized_run"],
                                      evidence_refs=current["authorized_run"]["result"]["evidence_records"], recovery_actions=[])
                    elif current["state"] == "cancelled" and not current["dispatch_started"]:
                        record.update(state="cancelled", recovery_actions=[])
            if record["state"] not in TERMINAL:
                record.update(state="uncertain", recovery_actions=["reconcile_worker_effects"])
            record["remote_error"] = error
            self._write(connection, record)
            return record

    def put_delegation(self, document):
        with self._transaction() as connection:
            self._capacity(connection)
            raw = encode(document)
            connection.execute("INSERT INTO delegations VALUES (?,?,?)", (document["delegation_id"], raw,
                                                                         hashlib.sha256(raw).hexdigest()))

    def get_delegation(self, identifier):
        with self._transaction() as connection:
            row = connection.execute("SELECT document,checksum FROM delegations WHERE id=?", (alias(identifier),)).fetchone()
            if row is None:
                raise OperationError("delegation_not_found")
            return self._decode(row)

    def accept_delegation(self, identifier, expected, peer):
        with self._transaction() as connection:
            row = connection.execute("SELECT document,checksum FROM delegations WHERE id=?", (alias(identifier),)).fetchone()
            if row is None:
                raise OperationError("delegation_not_found")
            document = self._decode(row)
            if document["state"] != "prepared":
                raise OperationError("delegation_replayed")
            if document["binding_digest"] != expected:
                raise OperationError("delegation_binding_changed")
            document.update(state="accepted", peer_response=peer)
            raw = encode(document)
            connection.execute("UPDATE delegations SET document=?,checksum=? WHERE id=?",
                               (raw, hashlib.sha256(raw).hexdigest(), identifier))
            return document

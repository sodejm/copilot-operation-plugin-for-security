"""Durable supervisor-owned run index. Cleanup remains in CleanupJournal."""

from __future__ import annotations

import hashlib
import os
import sqlite3
import stat
import uuid
from contextlib import contextmanager
from pathlib import Path

from cops.evidence.canonical import canonical, decode_json, utc_now

from .cleanup import CleanupJournal
from .remote_lifecycle import OBSERVATION_SCHEMA, payload_binding, validate_binding, validate_query


class RemoteRunError(RuntimeError):
    pass


def execution_binding(document):
    from cops.remote_worker import _validate_remote_execution_request

    request = _validate_remote_execution_request(document, expected_host=document["expected_host"],
                                                  expected_worker_identity=document["expected_worker_id"])
    return payload_binding(request.request_id, request.authorization_id, request.action_plan,
                           document["expected_host"], document["expected_worker_id"],
                           request.timeout_seconds, request.max_output_bytes)


class RemoteRunJournal(CleanupJournal):
    """Reuse the protected journal filesystem boundary, with separate run tables."""

    def __init__(self, path):
        self._owner_fd = None
        self._owner_pid = None
        super().__init__(path)
        with self._transaction() as connection:
            connection.execute("CREATE TABLE IF NOT EXISTS remote_metadata (key TEXT PRIMARY KEY,value TEXT NOT NULL)")
            connection.execute("CREATE TABLE IF NOT EXISTS remote_runs (id TEXT PRIMARY KEY,authorization_id TEXT UNIQUE,"
                               "checksum TEXT NOT NULL,document BLOB NOT NULL)")
            for key, value in (("schema", "1"), ("store_id", str(uuid.uuid4())), ("incarnation", str(uuid.uuid4()))):
                connection.execute("INSERT OR IGNORE INTO remote_metadata VALUES (?,?)", (key, value))
            if connection.execute("SELECT value FROM remote_metadata WHERE key='schema'").fetchone()[0] != "1":
                raise RemoteRunError("unsupported_remote_journal")

    def _prepare_path(self):
        super()._prepare_path()
        for suffix in ("", "-journal", "-wal", "-shm"):
            path = Path(str(self.path) + suffix)
            try:
                info = path.lstat()
            except FileNotFoundError:
                continue
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
                raise RemoteRunError("unsafe_remote_journal")

    @contextmanager
    def _transaction(self):
        connection = self._connect()
        try:
            connection.execute("PRAGMA busy_timeout=2000")
            connection.execute("PRAGMA max_page_count=131072")
            connection.execute("BEGIN IMMEDIATE")
            yield connection
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()

    def acquire_owner(self):
        import fcntl

        from .filesystem import open_directory_no_symlinks

        if self._owner_fd is not None:
            raise RemoteRunError("remote_supervisor_already_owned")
        parent = open_directory_no_symlinks(self.path.parent)
        try:
            descriptor = os.open(self.path.name + ".owner", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC,
                                 0o600, dir_fd=parent)
        finally:
            os.close(parent)
        try:
            info = os.fstat(descriptor)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
                raise RemoteRunError("unsafe_supervisor_owner")
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BaseException:
            os.close(descriptor)
            raise
        self._owner_fd, self._owner_pid = descriptor, os.getpid()

    def close_owner(self):
        if self._owner_fd is not None:
            os.close(self._owner_fd)
            self._owner_fd = None

    def register_socket(self, role, path):
        self._owner()
        if role not in {"execution", "control"}:
            raise RemoteRunError("invalid_socket_role")
        info = path.lstat()
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.geteuid():
            raise RemoteRunError("unsafe_supervisor_socket")
        with self._transaction() as connection:
            connection.execute("INSERT OR REPLACE INTO remote_metadata VALUES (?,?)",
                               ("socket_" + role, canonical({"device": info.st_dev, "inode": info.st_ino}).decode()))

    def remove_owned_socket(self, role, path):
        """Retire only a persisted endpoint belonging to the previous owner lease."""
        self._owner()
        if role not in {"execution", "control"}:
            raise RemoteRunError("invalid_socket_role")
        with self._transaction() as connection:
            row = connection.execute("SELECT value FROM remote_metadata WHERE key=?", ("socket_" + role,)).fetchone()
            try:
                info = path.lstat()
            except FileNotFoundError:
                info = None
            if info is not None:
                expected = decode_json(row[0].encode()) if row else None
                if (not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.geteuid()
                        or expected != {"device": info.st_dev, "inode": info.st_ino}):
                    raise RemoteRunError("supervisor_socket_not_owned")
                path.unlink()
            connection.execute("DELETE FROM remote_metadata WHERE key=?", ("socket_" + role,))

    def __del__(self):
        self.close_owner()

    def _owner(self):
        if self._owner_fd is None:
            self.acquire_owner()
        if self._owner_pid != os.getpid():
            raise RemoteRunError("execution_requires_supervisor_owner")

    def start_incarnation(self):
        self._owner()
        with self._transaction() as connection:
            connection.execute("UPDATE remote_metadata SET value=? WHERE key='incarnation'", (str(uuid.uuid4()),))
            for row in connection.execute("SELECT checksum,document FROM remote_runs").fetchall():
                record = self._decode_record(row)
                if record["state"] in {"accepted", "running"}:
                    record["state"] = "interrupted"
                    self._write(connection, record)

    @property
    def store_id(self):
        with self._transaction() as connection:
            return connection.execute("SELECT value FROM remote_metadata WHERE key='store_id'").fetchone()[0]

    @staticmethod
    def _decode_record(row):
        checksum, raw = row
        if hashlib.sha256(raw).hexdigest() != checksum:
            raise RemoteRunError("corrupt_remote_journal")
        return decode_json(raw, max_bytes=1024 * 1024)

    def _read(self, connection, execution_id):
        row = connection.execute("SELECT checksum,document FROM remote_runs WHERE id=?", (execution_id,)).fetchone()
        return self._decode_record(row) if row else None

    @staticmethod
    def _write(connection, record):
        record["revision"] += 1
        record["updated_at"] = utc_now()
        raw = canonical(record)
        connection.execute("UPDATE remote_runs SET checksum=?,document=? WHERE id=?",
                           (hashlib.sha256(raw).hexdigest(), raw, record["binding"]["execution_id"]))

    def admit(self, binding, principal):
        self._owner()
        validate_binding(binding)
        with self._transaction() as connection:
            existing = self._read(connection, binding["execution_id"])
            if existing:
                if existing["binding"] != binding or existing["principal"] != principal:
                    raise RemoteRunError("remote_admission_conflict")
                if existing["state"] != "completed":
                    raise RemoteRunError("remote_execution_not_repeatable")
                return existing
            return self._insert(connection, binding, principal)

    @staticmethod
    def _insert(connection, binding, principal, *, cancelled=False):
        if connection.execute("SELECT count(*) FROM remote_runs").fetchone()[0] >= 256:
            raise RemoteRunError("remote_journal_capacity")
        record = {"binding": binding, "principal": principal, "state": "cancelled" if cancelled else "accepted",
                  "revision": 1, "dispatch_started": False, "cancellation_requested": cancelled,
                  "authorized_run": None, "updated_at": utc_now()}
        raw = canonical(record)
        try:
            connection.execute("INSERT INTO remote_runs VALUES (?,?,?,?)", (binding["execution_id"],
                               binding["authorization_id"], hashlib.sha256(raw).hexdigest(), raw))
        except sqlite3.IntegrityError as exc:
            raise RemoteRunError("remote_authorization_reused") from exc
        return record

    def begin(self, execution_id):
        self._owner()
        with self._transaction() as connection:
            record = self._read(connection, execution_id)
            if record is None or record["state"] != "accepted":
                raise RemoteRunError("remote_admission_conflict")
            if record["cancellation_requested"]:
                record["state"] = "cancelled"
            else:
                record.update(state="running", dispatch_started=True)
            self._write(connection, record)
            return record["state"] == "running"

    def cancelled(self, execution_id):
        with self._transaction() as connection:
            record = self._read(connection, execution_id)
            if record is None:
                raise RemoteRunError("remote_run_disappeared")
            return record["cancellation_requested"]

    def finish(self, execution_id, result):
        self._owner()
        if len(canonical(result)) > 512 * 1024:
            raise RemoteRunError("remote_result_limit")
        with self._transaction() as connection:
            record = self._read(connection, execution_id)
            if record is None or record["state"] != "running":
                raise RemoteRunError("remote_completion_conflict")
            record.update(state="completed", authorized_run=result)
            self._write(connection, record)

    def interrupted(self, execution_id):
        self._owner()
        with self._transaction() as connection:
            record = self._read(connection, execution_id)
            if record and record["state"] in {"accepted", "running"}:
                record["state"] = "interrupted"
                self._write(connection, record)

    def observe(self, binding, principal, *, cancel=False, cleanup=None):
        validate_binding(binding)
        with self._transaction() as connection:
            metadata = dict(connection.execute("SELECT key,value FROM remote_metadata").fetchall())
            record = self._read(connection, binding["execution_id"])
            if record is not None:
                if record["binding"] != binding or record["principal"] != principal:
                    raise RemoteRunError("remote_query_binding_mismatch")
                if cancel and record["state"] in {"accepted", "running", "interrupted"} and not record["cancellation_requested"]:
                    record["cancellation_requested"] = True
                    self._write(connection, record)
            elif cancel:
                # The same transaction arbitrates with admission, including the
                # capacity and one-use authorization reservation.
                record = self._insert(connection, binding, principal, cancelled=True)
            else:
                record = {"state": "not_found", "revision": 0, "dispatch_started": False,
                          "cancellation_requested": False, "authorized_run": None, "updated_at": utc_now()}
            observation = {key: value for key, value in record.items() if key not in {"principal", "binding"}}
        observation.update(schema_version=OBSERVATION_SCHEMA, binding=binding, store_id=metadata["store_id"],
                           incarnation=metadata["incarnation"], cleanup=cleanup)
        return observation


class RemoteRunService:
    def __init__(self, journal, worker, host, worker_identity, principal):
        self.journal = journal
        self.host, self.worker_identity, self.principal = host, worker_identity, principal
        self.worker = worker

    def execute(self, document, *, workspace_dir=None):
        from cops.remote_worker import handle_remote_execution_request

        if self.worker is None:
            raise RemoteRunError("control_service_cannot_execute")
        binding = execution_binding(document)
        if binding["host"] != self.host or binding["worker_identity"] != self.worker_identity:
            raise RemoteRunError("remote_endpoint_mismatch")
        record = self.journal.admit(binding, self.principal)
        if record["state"] == "completed":
            return {"protocol": document["protocol"], "request_id": document["request_id"],
                    "host": self.host, "worker_id": self.worker_identity, "payload": record["authorized_run"]}
        try:
            if not self.journal.begin(binding["execution_id"]):
                raise RemoteRunError("cancelled_before_dispatch")
            from .process import cancellation_scope

            with cancellation_scope(lambda: self.journal.cancelled(binding["execution_id"])):
                response = handle_remote_execution_request(document, expected_host=self.host,
                    expected_worker_identity=self.worker_identity, worker=self.worker, workspace_dir=workspace_dir)
            self.journal.finish(binding["execution_id"], response["payload"])
            return response
        except BaseException:
            self.journal.interrupted(binding["execution_id"])
            raise

    def control(self, query, *, cleanup=None):
        payload = validate_query(query, self.host, self.worker_identity)
        observation = self.journal.observe(payload["binding"], self.principal,
                                           cancel=payload["operation"] == "cancel", cleanup=cleanup)
        return {"protocol": query["protocol"], "request_id": query["request_id"],
                "host": self.host, "worker_id": self.worker_identity, "payload": observation}

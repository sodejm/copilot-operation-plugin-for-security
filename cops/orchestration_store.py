"""Private, checkout-bound persistence for orchestration handoff records.

The records describe local persistence only. They confer no authority to run a
plan, dispatch an agent, or approve an action.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import secrets
import sqlite3
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from cops.evidence.filesystem import SecureDirectoryError, open_directory_no_symlinks

_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_RUN_ID = re.compile(r"[0-9a-f]{32}\Z")
_LABEL = re.compile(r"[A-Za-z][A-Za-z0-9._-]{0,63}\Z")
_DB_NAME = "run.sqlite3"
_MAX_TRANSITIONS = 1024
_MAX_EVIDENCE_BYTES = 65536
_MAX_JSON_DEPTH = 16
_MAX_JSON_ITEMS = 4096
_OPEN_FLAGS = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
_DIR_FLAGS = _OPEN_FLAGS | getattr(os, "O_DIRECTORY", 0)


class RunStoreError(Exception):
    """The private store cannot safely serve the requested operation."""

    code = "storage_unavailable"


class RunIntegrityError(RunStoreError):
    """The saved run is malformed or incompatible with this implementation."""

    code = "integrity_error"


class RunConflict(RunStoreError):
    """The expected version or handoff identity is no longer available."""

    code = "conflict"


class RunNotFound(RunStoreError):
    """No run exists under this checkout binding."""

    code = "not_found"


_PUBLIC_MESSAGES = {
    "storage_unavailable": "Private run storage is unavailable.",
    "integrity_error": "The saved run failed integrity checks.",
    "conflict": "The run changed or the handoff already exists.",
    "not_found": "The run was not found.",
}


def run_response(run: dict[str, Any]) -> dict[str, Any]:
    """Wrap a run snapshot in the versioned application response."""

    return {"schema_version": "cops.mcp-response/v1", "ok": True, "run": run}


def error_response(error: RunStoreError) -> dict[str, Any]:
    """Return a bounded public error without exception or filesystem details."""

    if not isinstance(error, RunStoreError):
        raise TypeError("error must be a RunStoreError")
    return {
        "schema_version": "cops.mcp-response/v1",
        "ok": False,
        "error": {"code": error.code, "message": _PUBLIC_MESSAGES[error.code]},
    }


def _digest(value: str, label: str) -> str:
    if not isinstance(value, str) or _DIGEST.fullmatch(value) is None:
        raise ValueError(f"{label} must be a lowercase SHA-256 digest")
    return value


def _run_id(value: str) -> str:
    if not isinstance(value, str) or _RUN_ID.fullmatch(value) is None:
        raise ValueError("run_id must be 32 lowercase hex characters")
    return value


def _label(value: str, name: str) -> str:
    if not isinstance(value, str) or _LABEL.fullmatch(value) is None:
        raise ValueError(f"{name} must be a bounded opaque identifier")
    return value


def _absolute_path(value: Path | str, name: str) -> Path:
    path = Path(value)
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError(f"{name} must be an absolute path without parent traversal")
    return path


def _private_dir(fd: int) -> None:
    metadata = os.fstat(fd)
    if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.geteuid() or stat.S_IMODE(metadata.st_mode) != 0o700:
        raise RunStoreError("unsafe private directory")


def _file_metadata(metadata: os.stat_result) -> None:
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid != os.geteuid()
        or stat.S_IMODE(metadata.st_mode) != 0o600
        or metadata.st_nlink != 1
    ):
        raise RunStoreError("unsafe private file")


def _identity(metadata: os.stat_result) -> tuple[int, int]:
    return (metadata.st_dev, metadata.st_ino)


def _pairs_no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _bad_constant(_value: str) -> None:
    raise ValueError("non-finite JSON number")


def _evidence(value: bytes) -> tuple[str, str]:
    if not isinstance(value, bytes) or len(value) > _MAX_EVIDENCE_BYTES:
        raise ValueError("evidence must be bounded UTF-8 JSON bytes")
    try:
        source = value.decode("utf-8", errors="strict")
        parsed = json.loads(source, object_pairs_hook=_pairs_no_duplicates, parse_constant=_bad_constant)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise ValueError("evidence must be valid UTF-8 JSON") from error
    if not isinstance(parsed, dict):
        raise ValueError("evidence JSON must contain an object")

    items = 0

    def bounded(node: Any, depth: int) -> None:
        nonlocal items
        if depth > _MAX_JSON_DEPTH:
            raise ValueError("evidence JSON is too deeply nested")
        if isinstance(node, (dict, list)):
            items += len(node)
            if items > _MAX_JSON_ITEMS:
                raise ValueError("evidence JSON has too many items")
            for child in (node.values() if isinstance(node, dict) else node):
                bounded(child, depth + 1)
        elif isinstance(node, float) and not math.isfinite(node):
            raise ValueError("evidence JSON contains a non-finite number")

    bounded(parsed, 1)
    return hashlib.sha256(value).hexdigest(), source


def _handoff(value: dict[str, str]) -> dict[str, str]:
    if not isinstance(value, dict) or set(value) != {"handoff_id", "from_actor", "to_actor"}:
        raise ValueError("handoff must have exactly three identifiers")
    return {name: _label(value[name], name) for name in ("handoff_id", "from_actor", "to_actor")}


class RunStore:
    """Record immutable plan bindings and atomic, versioned local handoffs."""

    def __init__(self, state_root: Path | str, checkout_dir: Path | str, snapshot_sha256: str) -> None:
        if os.name != "posix" or not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
            raise RunStoreError("safe POSIX directory access is unavailable")
        self.state_root = _absolute_path(state_root, "state_root")
        self.checkout_dir = _absolute_path(checkout_dir, "checkout_dir")
        self.snapshot_sha256 = _digest(snapshot_sha256, "snapshot_sha256")
        self.checkout_key = hashlib.sha256(os.fsencode(self.checkout_dir)).hexdigest()
        try:
            checkout_fd = open_directory_no_symlinks(self.checkout_dir)
            try:
                self._checkout_identity = _identity(os.fstat(checkout_fd))
            finally:
                os.close(checkout_fd)
            self._create_root()
            root_fd = open_directory_no_symlinks(self.state_root)
            try:
                _private_dir(root_fd)
                self._root_identity = _identity(os.fstat(root_fd))
            finally:
                os.close(root_fd)
        except (OSError, SecureDirectoryError) as error:
            raise RunStoreError("private run storage is unavailable") from error

    def _create_root(self) -> None:
        parent_fd = open_directory_no_symlinks(self.state_root.parent)
        try:
            try:
                os.mkdir(self.state_root.name, mode=0o700, dir_fd=parent_fd)
            except FileExistsError:
                pass
        finally:
            os.close(parent_fd)

    def _check_checkout(self) -> None:
        try:
            fd = open_directory_no_symlinks(self.checkout_dir)
            try:
                if _identity(os.fstat(fd)) != self._checkout_identity:
                    raise RunIntegrityError("checkout directory changed")
            finally:
                os.close(fd)
        except OSError as error:
            raise RunIntegrityError("checkout directory changed") from error

    @contextmanager
    def _directory(self, run_id: str) -> Iterator[int]:
        _run_id(run_id)
        self._check_checkout()
        root_fd = namespace_fd = run_fd = -1
        try:
            root_fd = open_directory_no_symlinks(self.state_root)
            _private_dir(root_fd)
            if _identity(os.fstat(root_fd)) != self._root_identity:
                raise RunIntegrityError("private state root changed")
            namespace_fd = os.open(self.checkout_key, _DIR_FLAGS, dir_fd=root_fd)
            _private_dir(namespace_fd)
            try:
                run_fd = os.open(run_id, _DIR_FLAGS, dir_fd=namespace_fd)
            except FileNotFoundError as error:
                raise RunNotFound("run not found") from error
            _private_dir(run_fd)
            self._check_run_path(run_id, run_fd)
            yield run_fd
            self._check_checkout()
            self._check_run_path(run_id, run_fd)
        except (OSError, SecureDirectoryError) as error:
            raise RunStoreError("private run storage is unavailable") from error
        finally:
            for fd in (run_fd, namespace_fd, root_fd):
                if fd >= 0:
                    os.close(fd)

    def _check_run_path(self, run_id: str, expected_fd: int) -> None:
        try:
            reopened = open_directory_no_symlinks(self.state_root / self.checkout_key / run_id)
            try:
                _private_dir(reopened)
                if _identity(os.fstat(reopened)) != _identity(os.fstat(expected_fd)):
                    raise RunIntegrityError("run directory changed")
            finally:
                os.close(reopened)
        except OSError as error:
            raise RunIntegrityError("run directory changed") from error

    def _create_run_files(self, run_id: str) -> None:
        root_fd = namespace_fd = run_fd = db_fd = -1
        try:
            root_fd = open_directory_no_symlinks(self.state_root)
            _private_dir(root_fd)
            if _identity(os.fstat(root_fd)) != self._root_identity:
                raise RunIntegrityError("private state root changed")
            try:
                os.mkdir(self.checkout_key, mode=0o700, dir_fd=root_fd)
            except FileExistsError:
                pass
            namespace_fd = os.open(self.checkout_key, _DIR_FLAGS, dir_fd=root_fd)
            _private_dir(namespace_fd)
            os.mkdir(run_id, mode=0o700, dir_fd=namespace_fd)
            run_fd = os.open(run_id, _DIR_FLAGS, dir_fd=namespace_fd)
            _private_dir(run_fd)
            db_fd = os.open(
                _DB_NAME,
                os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
                0o600,
                dir_fd=run_fd,
            )
            _file_metadata(os.fstat(db_fd))
        except OSError as error:
            raise RunStoreError("private run storage is unavailable") from error
        finally:
            for fd in (db_fd, run_fd, namespace_fd, root_fd):
                if fd >= 0:
                    os.close(fd)

    @staticmethod
    def _check_sidecars(run_fd: int) -> None:
        for suffix in ("-journal", "-wal", "-shm"):
            try:
                metadata = os.stat(_DB_NAME + suffix, dir_fd=run_fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            if suffix != "-journal":
                raise RunStoreError("unexpected SQLite sidecar")
            _file_metadata(metadata)

    @contextmanager
    def _connection(self, run_id: str, *, write: bool, initialize: bool = False) -> Iterator[sqlite3.Connection]:
        """Open one verified database; callers manage their own transactions."""

        db_fd = -1
        with self._directory(run_id) as run_fd:
            try:
                self._check_sidecars(run_fd)
                db_fd = os.open(_DB_NAME, _OPEN_FLAGS, dir_fd=run_fd)
                original = os.fstat(db_fd)
                _file_metadata(original)
                db_path = self.state_root / self.checkout_key / run_id / _DB_NAME
                uri = db_path.as_uri() + "?mode=rw&nofollow=1"
                db = sqlite3.connect(uri, uri=True, isolation_level=None, timeout=5.0)
                try:
                    self._check_run_path(run_id, run_fd)
                    if _identity(os.stat(_DB_NAME, dir_fd=run_fd, follow_symlinks=False)) != _identity(original):
                        raise RunIntegrityError("database file changed")
                    db.execute("PRAGMA trusted_schema = OFF")
                    db.execute("PRAGMA foreign_keys = ON")
                    db.execute("PRAGMA busy_timeout = 5000")
                    db.execute("PRAGMA synchronous = FULL")
                    if initialize:
                        db.execute("PRAGMA journal_mode = DELETE")
                    elif db.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
                        raise RunIntegrityError("unsupported SQLite journal mode")
                    if db.execute("PRAGMA trusted_schema").fetchone()[0] != 0 or db.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
                        raise RunStoreError("SQLite integrity controls unavailable")
                    if db.execute("PRAGMA synchronous").fetchone()[0] != 2:
                        raise RunStoreError("SQLite synchronous mode unavailable")
                    if not write:
                        db.execute("PRAGMA query_only = ON")
                    yield db
                finally:
                    db.close()
                    self._check_sidecars(run_fd)
                    self._check_run_path(run_id, run_fd)
                    current = os.stat(_DB_NAME, dir_fd=run_fd, follow_symlinks=False)
                    _file_metadata(current)
                    if _identity(current) != _identity(original):
                        raise RunIntegrityError("database file changed")
            except OSError as error:
                raise RunStoreError("private run storage is unavailable") from error
            finally:
                if db_fd >= 0:
                    os.close(db_fd)

    @staticmethod
    def _initialize(db: sqlite3.Connection, run_id: str, checkout_key: str, checkout_identity: tuple[int, int], snapshot: str, plan: str) -> None:
        db.execute("BEGIN IMMEDIATE")
        try:
            for statement in (
                """CREATE TABLE binding (
                    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                    run_id TEXT NOT NULL, checkout_key TEXT NOT NULL,
                    checkout_dev TEXT NOT NULL, checkout_ino TEXT NOT NULL,
                    snapshot_sha256 TEXT NOT NULL, plan_sha256 TEXT NOT NULL,
                    version INTEGER NOT NULL CHECK (version BETWEEN 0 AND 1024)
                )""",
                """CREATE TABLE handoffs (
                    handoff_id TEXT PRIMARY KEY, from_actor TEXT NOT NULL,
                    to_actor TEXT NOT NULL, sequence INTEGER NOT NULL UNIQUE
                )""",
                """CREATE TABLE evidence (
                    sha256 TEXT PRIMARY KEY, json_bytes BLOB NOT NULL
                )""",
                """CREATE TABLE history (
                    version INTEGER PRIMARY KEY,
                    handoff_id TEXT NOT NULL UNIQUE REFERENCES handoffs(handoff_id),
                    evidence_sha256 TEXT NOT NULL REFERENCES evidence(sha256),
                    status TEXT NOT NULL CHECK (status = 'recorded')
                )""",
            ):
                db.execute(statement)
            db.execute(
                "INSERT INTO binding VALUES (1, ?, ?, ?, ?, ?, ?, 0)",
                (run_id, checkout_key, str(checkout_identity[0]), str(checkout_identity[1]), snapshot, plan),
            )
            db.execute("PRAGMA user_version = 1")
            db.commit()
        except BaseException:
            db.rollback()
            raise

    def create_run(self, plan_sha256: str) -> dict[str, Any]:
        plan = _digest(plan_sha256, "plan_sha256")
        self._check_checkout()
        run_id = secrets.token_hex(16)
        self._create_run_files(run_id)
        try:
            with self._connection(run_id, write=True, initialize=True) as db:
                self._initialize(db, run_id, self.checkout_key, self._checkout_identity, self.snapshot_sha256, plan)
            return self.read_run(run_id)
        except sqlite3.Error as error:
            raise RunIntegrityError("database initialization failed") from error

    def _load(self, db: sqlite3.Connection, run_id: str) -> dict[str, Any]:
        if db.execute("PRAGMA user_version").fetchone()[0] != 1:
            raise RunIntegrityError("incompatible database version")
        if db.execute("PRAGMA quick_check(1)").fetchone()[0] != "ok":
            raise RunIntegrityError("database integrity check failed")
        if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
            raise RunIntegrityError("database foreign key check failed")
        rows = db.execute("SELECT run_id, checkout_key, checkout_dev, checkout_ino, snapshot_sha256, plan_sha256, version FROM binding LIMIT 2").fetchall()
        if len(rows) != 1:
            raise RunIntegrityError("invalid run binding")
        saved_id, key, dev, ino, snapshot, plan, version = rows[0]
        if (
            saved_id != run_id or key != self.checkout_key
            or dev != str(self._checkout_identity[0]) or ino != str(self._checkout_identity[1])
            or snapshot != self.snapshot_sha256 or not isinstance(plan, str)
            or _DIGEST.fullmatch(plan) is None or type(version) is not int
            or not 0 <= version <= _MAX_TRANSITIONS
        ):
            raise RunIntegrityError("run binding drift or corruption")
        handoff_rows = db.execute("SELECT handoff_id, from_actor, to_actor, sequence FROM handoffs ORDER BY sequence LIMIT 1025").fetchall()
        evidence_rows = db.execute("SELECT sha256, json_bytes FROM evidence LIMIT 1025").fetchall()
        history_rows = db.execute("SELECT version, handoff_id, evidence_sha256, status FROM history ORDER BY version LIMIT 1025").fetchall()
        if len(history_rows) != version or len(handoff_rows) != version or len(evidence_rows) > version:
            raise RunIntegrityError("inconsistent run row counts")
        handoffs = []
        for index, (handoff_id, from_actor, to_actor, sequence) in enumerate(handoff_rows, 1):
            try:
                handoff = _handoff({"handoff_id": handoff_id, "from_actor": from_actor, "to_actor": to_actor})
            except ValueError as error:
                raise RunIntegrityError("invalid saved handoff") from error
            if sequence != index:
                raise RunIntegrityError("noncontiguous handoffs")
            handoffs.append(handoff)
        evidence_by_hash = {}
        for digest, raw in evidence_rows:
            if not isinstance(raw, bytes) or not isinstance(digest, str):
                raise RunIntegrityError("invalid saved evidence")
            try:
                actual, source = _evidence(raw)
            except ValueError as error:
                raise RunIntegrityError("invalid saved evidence") from error
            if digest != actual:
                raise RunIntegrityError("evidence digest mismatch")
            evidence_by_hash[digest] = source
        history = []
        evidence = []
        seen = set()
        for index, (saved_version, handoff_id, digest, status) in enumerate(history_rows, 1):
            if (
                saved_version != index or handoff_id != handoffs[index - 1]["handoff_id"]
                or digest not in evidence_by_hash or status != "recorded"
            ):
                raise RunIntegrityError("invalid saved history")
            history.append({"version": index, "handoff_id": handoff_id, "evidence_sha256": digest, "status": "recorded"})
            if digest not in seen:
                evidence.append({"sha256": digest, "json": evidence_by_hash[digest]})
                seen.add(digest)
        if len(seen) != len(evidence_by_hash):
            raise RunIntegrityError("orphan evidence record")
        return {
            "schema_version": "cops.orchestration-run/v1",
            "run_id": run_id,
            "version": version,
            "snapshot_sha256": snapshot,
            "plan_sha256": plan,
            "handoffs": handoffs,
            "history": history,
            "evidence": evidence,
        }

    def read_run(self, run_id: str) -> dict[str, Any]:
        _run_id(run_id)
        try:
            with self._connection(run_id, write=False) as db:
                db.execute("BEGIN")
                try:
                    return self._load(db, run_id)
                finally:
                    db.rollback()
        except sqlite3.Error as error:
            raise RunIntegrityError("saved run could not be read") from error

    def append_transition(self, run_id: str, expected_version: int, handoff: dict[str, str], evidence: bytes) -> dict[str, Any]:
        _run_id(run_id)
        if type(expected_version) is not int or not 0 <= expected_version < _MAX_TRANSITIONS:
            raise ValueError("expected_version is outside the supported range")
        clean_handoff = _handoff(handoff)
        digest, _source = _evidence(evidence)
        try:
            with self._connection(run_id, write=True) as db:
                db.execute("BEGIN IMMEDIATE")
                try:
                    current = self._load(db, run_id)
                    if current["version"] != expected_version or any(
                        saved["handoff_id"] == clean_handoff["handoff_id"] for saved in current["handoffs"]
                    ):
                        raise RunConflict("version or handoff conflict")
                    db.execute("INSERT OR IGNORE INTO evidence(sha256, json_bytes) VALUES (?, ?)", (digest, evidence))
                    stored = db.execute("SELECT json_bytes FROM evidence WHERE sha256 = ?", (digest,)).fetchone()
                    if stored is None or stored[0] != evidence:
                        raise RunIntegrityError("evidence digest collision or corruption")
                    next_version = expected_version + 1
                    db.execute(
                        "INSERT INTO handoffs(handoff_id, from_actor, to_actor, sequence) VALUES (?, ?, ?, ?)",
                        (clean_handoff["handoff_id"], clean_handoff["from_actor"], clean_handoff["to_actor"], next_version),
                    )
                    db.execute(
                        "INSERT INTO history(version, handoff_id, evidence_sha256, status) VALUES (?, ?, ?, 'recorded')",
                        (next_version, clean_handoff["handoff_id"], digest),
                    )
                    changed = db.execute("UPDATE binding SET version = ? WHERE singleton = 1 AND version = ?", (next_version, expected_version))
                    if changed.rowcount != 1:
                        raise RunConflict("version conflict")
                    db.commit()
                except BaseException:
                    db.rollback()
                    raise
            return self.read_run(run_id)
        except sqlite3.IntegrityError as error:
            raise RunConflict("handoff conflict") from error
        except sqlite3.Error as error:
            raise RunIntegrityError("run transition failed") from error

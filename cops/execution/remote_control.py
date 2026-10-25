"""Separate bounded control process; never executes adapters or consumes approval."""

from __future__ import annotations

import multiprocessing
import os
import socket
import stat
import struct
import sys
import time

from cops.evidence.canonical import decode_json

from .cleanup import CleanupJournal
from .filesystem import open_directory_no_symlinks
from .remote_lifecycle import validate_query
from .remote_runs import RemoteRunJournal, RemoteRunService
from .supervisor_attestation import SupervisorResponseAttestor


def control_socket_path(config):
    return config.socket_path.with_name(config.socket_path.name + ".control")


def principal(config):
    return f"relay:{config.relay_uid}:{config.relay_gid}"


def serve_control_connection(connection, config, journal, attestor, *, cleanup_journal=None):
    from cops.worker_supervisor import MAX_RESPONSE_BYTES, _read_complete_request

    if not sys.platform.startswith("linux") or not hasattr(socket, "SO_PEERCRED"):
        raise RuntimeError("control_peer_credentials_unavailable")
    _, uid, gid = struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
    if (uid, gid) != (config.relay_uid, config.relay_gid):
        raise RuntimeError("control_peer_mismatch")
    raw = _read_complete_request(connection, time.monotonic() + 2)
    query = decode_json(raw[:-1], max_bytes=64 * 1024)
    payload = validate_query(query, config.expected_host, config.worker_identity)
    cleanup = (cleanup_journal.receipt_observation(payload["binding"]["authorization_id"])
               if cleanup_journal is not None else None)
    service = RemoteRunService(journal, None, config.expected_host, config.worker_identity, principal(config))
    response = service.control(query, cleanup=cleanup)
    from cops.evidence.canonical import canonical

    encoded = attestor.attest(raw, canonical(response) + b"\n")
    if len(encoded) > MAX_RESPONSE_BYTES:
        raise RuntimeError("control_response_limit")
    connection.settimeout(2)
    connection.sendall(encoded)


def _unlink_owned(path, identity):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    if stat.S_ISSOCK(info.st_mode) and (info.st_dev, info.st_ino) == identity:
        path.unlink()


def _control_main(config, journal_path, ready, stop, owner_pid):
    path = control_socket_path(config)
    identity = None
    try:
        if (not sys.platform.startswith("linux") or os.getppid() != owner_pid
                or (os.geteuid(), os.getegid()) != (config.supervisor_uid, config.supervisor_gid)):
            raise RuntimeError("control_identity_unavailable")
        parent_fd = open_directory_no_symlinks(path.parent)
        try:
            parent = os.fstat(parent_fd)
        finally:
            os.close(parent_fd)
        if (parent.st_uid, parent.st_gid, stat.S_IMODE(parent.st_mode)) != (
            config.supervisor_uid, config.supervisor_gid, 0o2710
        ):
            raise RuntimeError("unsafe_control_directory")
        if path.exists() or path.is_symlink():
            raise RuntimeError("control_socket_exists")
        journal = RemoteRunJournal(journal_path)
        cleanup = CleanupJournal(config.cleanup_journal_path)
        attestor = SupervisorResponseAttestor.from_file(config.attestation_key_id, config.attestation_key_path)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            old_umask = os.umask(0o117)
            try:
                listener.bind(str(path))
            finally:
                os.umask(old_umask)
            path.chmod(0o660)
            info = path.lstat()
            if (not stat.S_ISSOCK(info.st_mode) or (info.st_uid, info.st_gid) != (
                config.supervisor_uid, config.supervisor_gid
            )):
                raise RuntimeError("unsafe_control_socket")
            identity = (info.st_dev, info.st_ino)
            listener.listen(8)
            listener.settimeout(0.25)
            ready.send(identity)
            ready.close()
            while not stop.is_set() and os.getppid() == owner_pid:
                try:
                    connection, _ = listener.accept()
                except TimeoutError:
                    continue
                with connection:
                    try:
                        serve_control_connection(connection, config, journal, attestor, cleanup_journal=cleanup)
                    except (OSError, ValueError, RuntimeError):
                        # No exception values, paths or private input reach the relay.
                        continue
    except (OSError, ValueError, RuntimeError):
        try:
            ready.send(None)
        except (OSError, EOFError):
            pass
    finally:
        ready.close()
        if identity is not None:
            _unlink_owned(path, identity)


class ControlProcess:
    def __init__(self, config, journal_path):
        context = multiprocessing.get_context("spawn")
        reader, writer = context.Pipe(duplex=False)
        self.stop = context.Event()
        self.path = control_socket_path(config)
        self.identity = None
        self.process = context.Process(target=_control_main,
                                       args=(config, journal_path, writer, self.stop, os.getpid()), daemon=True)
        try:
            self.process.start()
            writer.close()
            if not reader.poll(10):
                raise RuntimeError("control_startup_timeout")
            self.identity = reader.recv()
            if self.identity is None:
                raise RuntimeError("control_startup_failed")
        except BaseException:
            self.close()
            raise
        finally:
            reader.close()
            writer.close()

    def close(self):
        self.stop.set()
        if self.process.pid is not None:
            self.process.join(timeout=3)
            if self.process.is_alive():
                self.process.terminate()
                self.process.join(timeout=2)
        if self.identity is not None:
            _unlink_owned(self.path, self.identity)

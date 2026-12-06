"""Protected local endpoint identity inventory reader; no SSH connection support."""

from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import json
import os
import re
import stat
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any

from cops.evidence.filesystem import SecureDirectoryError, open_directory_no_symlinks

from .attestation import SupervisorAttestationError, load_attestation_key, validate_attestation_key_id

SSH_PROTOCOL = "cops.remote-worker/v1"


SSH_ENDPOINT_INVENTORY_SCHEMA = "cops.ssh-remote-endpoint-inventory/v1"


_HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


_IDENTITY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")


_USERNAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,63}")


_HOST_KEY_ALGORITHMS = frozenset(
    {
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "sk-ecdsa-sha2-nistp256@openssh.com",
        "sk-ssh-ed25519@openssh.com",
        "ssh-ed25519",
    }
)


_MAX_PIN_BYTES = 16 * 1024


_MAX_INVENTORY_BYTES = 64 * 1024


_READ_CHUNK = 64 * 1024


class SSHTransportError(RuntimeError):
    """The remote exchange could not be authenticated or completed safely."""


@dataclass(frozen=True)
class SSHRemoteEndpoint:
    """Pinned configuration for one expected remote worker."""

    host: str
    port: int
    username: str
    worker_id: str
    known_hosts_path: Path
    remote_command: tuple[str, ...]
    attestation_key_id: str = ""
    attestation_key: bytes = field(default=b"", repr=False)

    def __post_init__(self) -> None:
        _validate_host(self.host)
        if not isinstance(self.port, int) or isinstance(self.port, bool) or not 1 <= self.port <= 65_535:
            raise ValueError("SSH port must be an integer from 1 through 65535")
        if not isinstance(self.username, str) or _USERNAME.fullmatch(self.username) is None:
            raise ValueError("SSH username is invalid")
        _validate_identity(self.worker_id, "worker identity")
        if not isinstance(self.known_hosts_path, Path):
            raise TypeError("known_hosts_path must be a pathlib.Path")
        if not self.known_hosts_path.is_absolute():
            raise ValueError("known_hosts_path must be absolute")
        if not isinstance(self.remote_command, tuple) or not self.remote_command:
            raise ValueError("remote_command must be a non-empty tuple")
        for argument in self.remote_command:
            if (
                not isinstance(argument, str)
                or not argument
                or len(argument) > 4096
                or any(character in argument for character in ("\x00", "\r", "\n"))
            ):
                raise ValueError("remote command contains an invalid argument")
        if bool(self.attestation_key_id) != bool(self.attestation_key):
            raise ValueError("supervisor attestation key ID and key must be configured together")
        if self.attestation_key_id:
            try:
                validate_attestation_key_id(self.attestation_key_id)
            except SupervisorAttestationError as err:
                raise ValueError("supervisor attestation key ID is invalid") from err
            if not isinstance(self.attestation_key, bytes) or len(self.attestation_key) != 32:
                raise ValueError("supervisor attestation key must contain 32 bytes")


def endpoint_identity(endpoint: SSHRemoteEndpoint) -> dict[str, Any]:
    """Return the canonical, non-secret identity of the complete configured endpoint."""
    pin, algorithm = _load_exact_host_pin(endpoint)
    return {
        "host": endpoint.host,
        "port": endpoint.port,
        "username": endpoint.username,
        "worker_identity": endpoint.worker_id,
        "remote_command": list(endpoint.remote_command),
        "host_key_algorithm": algorithm,
        "known_hosts_pin_sha256": hashlib.sha256(pin).hexdigest(),
        "attestation_key_id": endpoint.attestation_key_id,
        "attestation_key_sha256": hashlib.sha256(endpoint.attestation_key).hexdigest(),
    }


@dataclass(frozen=True)
class SSHRemoteEndpointInventory:
    """Owner-provisioned mapping from approved worker identities to SSH endpoints."""

    schema_version: str
    endpoints: Mapping[str, SSHRemoteEndpoint]
    _file_verified: bool = field(default=False, init=False, repr=False, compare=False)

    SCHEMA_VERSION = SSH_ENDPOINT_INVENTORY_SCHEMA

    def __post_init__(self) -> None:
        object.__setattr__(self, "endpoints", MappingProxyType(dict(self.endpoints)))

    @classmethod
    def from_file(cls, path: Path | str) -> SSHRemoteEndpointInventory:
        """Load an exact-schema endpoint inventory through protected POSIX file access."""
        _require_posix_controls()
        source = Path(path)
        if not source.is_absolute() or source.name in ("", ".", ".."):
            raise SSHTransportError("SSH endpoint inventory path must be absolute")

        parent_descriptor = -1
        descriptor = -1
        try:
            parent_descriptor = open_directory_no_symlinks(source.parent)
            descriptor = os.open(
                source.name,
                os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0),
                dir_fd=parent_descriptor,
            )
            metadata = os.fstat(descriptor)
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077:
                raise SSHTransportError("SSH endpoint inventory must be an owner-only regular file")
            if metadata.st_size > _MAX_INVENTORY_BYTES:
                raise SSHTransportError("SSH endpoint inventory exceeds the configured byte limit")
            raw = _read_bounded(
                descriptor,
                _MAX_INVENTORY_BYTES,
                overflow_message="SSH endpoint inventory exceeds the configured byte limit",
            )
        except SSHTransportError:
            raise
        except (OSError, SecureDirectoryError) as err:
            raise SSHTransportError("SSH endpoint inventory cannot be opened securely") from err
        finally:
            if descriptor >= 0:
                os.close(descriptor)
            if parent_descriptor >= 0:
                os.close(parent_descriptor)

        document = _decode_endpoint_inventory(raw)
        expected_fields = {"schema_version", "workers"}
        if not isinstance(document, dict) or set(document) != expected_fields:
            raise SSHTransportError("SSH endpoint inventory fields do not match the required schema")
        if document["schema_version"] != cls.SCHEMA_VERSION:
            raise SSHTransportError("unsupported SSH endpoint inventory schema version")
        workers = document["workers"]
        if not isinstance(workers, list) or not workers:
            raise SSHTransportError("SSH endpoint inventory workers must be a non-empty list")

        endpoints: dict[str, SSHRemoteEndpoint] = {}
        entry_fields = {
            "attestation_key_id",
            "attestation_key_path",
            "host",
            "known_hosts_path",
            "port",
            "remote_command",
            "username",
            "worker_id",
        }
        for entry in workers:
            if not isinstance(entry, dict) or set(entry) != entry_fields:
                raise SSHTransportError("SSH endpoint inventory worker fields do not match the required schema")
            worker_id = entry["worker_id"]
            if not isinstance(worker_id, str):
                raise SSHTransportError("SSH endpoint inventory worker identity is invalid")
            try:
                _validate_identity(worker_id, "worker identity")
            except ValueError as err:
                raise SSHTransportError("SSH endpoint inventory worker identity is invalid") from err
            if worker_id in endpoints:
                raise SSHTransportError("SSH endpoint inventory contains a duplicate worker identity")

            remote_command = entry["remote_command"]
            if not isinstance(remote_command, list):
                raise SSHTransportError("SSH endpoint inventory remote command must be a non-empty string list")
            known_hosts_path = entry["known_hosts_path"]
            attestation_key_path = entry["attestation_key_path"]
            if not isinstance(known_hosts_path, str) or not isinstance(attestation_key_path, str):
                raise SSHTransportError("SSH endpoint inventory known-hosts path is invalid")
            try:
                attestation_key = load_attestation_key(Path(attestation_key_path))
                endpoint = SSHRemoteEndpoint(
                    host=entry["host"],
                    port=entry["port"],
                    username=entry["username"],
                    worker_id=worker_id,
                    known_hosts_path=Path(known_hosts_path),
                    remote_command=tuple(remote_command),
                    attestation_key_id=entry["attestation_key_id"],
                    attestation_key=attestation_key,
                )
            except (TypeError, ValueError, SupervisorAttestationError) as err:
                raise SSHTransportError("SSH endpoint inventory contains an invalid worker endpoint") from err
            endpoints[worker_id] = endpoint

        inventory = cls(schema_version=cls.SCHEMA_VERSION, endpoints=endpoints)
        object.__setattr__(inventory, "_file_verified", True)
        return inventory

    @property
    def is_verified(self) -> bool:
        """Whether the inventory passed the protected file loader."""
        return self._file_verified

    def resolve(self, worker_id: str) -> SSHRemoteEndpoint:
        """Resolve one exact worker identity without accepting caller endpoint fields."""
        if not self.is_verified:
            raise SSHTransportError("a verified owner-provisioned SSH endpoint inventory is required")
        try:
            _validate_identity(worker_id, "worker identity")
        except ValueError as err:
            raise SSHTransportError("SSH worker identity is invalid") from err
        try:
            return self.endpoints[worker_id]
        except KeyError as err:
            raise SSHTransportError("SSH worker identity is not present in the trusted inventory") from err


def _validate_host(host: str) -> None:
    if not isinstance(host, str) or not host or len(host) > 253 or host.endswith("."):
        raise ValueError("SSH host must be a canonical DNS name or IP address")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if (
            re.fullmatch(r"[0-9.]+", host)
            or host != host.lower()
            or any(_HOST_LABEL.fullmatch(label) is None for label in host.split("."))
        ):
            raise ValueError("SSH host must be a canonical DNS name or IP address") from None
    else:
        if str(address) != host:
            raise ValueError("SSH host must use canonical IP address spelling")


def _validate_identity(value: str, label: str) -> None:
    if not isinstance(value, str) or _IDENTITY.fullmatch(value) is None:
        raise ValueError(f"{label} is invalid")


def _expected_known_host(endpoint: SSHRemoteEndpoint) -> str:
    return endpoint.host if endpoint.port == 22 else f"[{endpoint.host}]:{endpoint.port}"


def _load_exact_host_pin(endpoint: SSHRemoteEndpoint) -> tuple[bytes, str]:
    path = endpoint.known_hosts_path
    if path.name in ("", ".", ".."):
        raise SSHTransportError("SSH known-host pin is invalid")
    parent_descriptor = -1
    descriptor = -1
    try:
        parent_descriptor = open_directory_no_symlinks(path.parent)
        descriptor = os.open(
            path.name,
            os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0),
            dir_fd=parent_descriptor,
        )
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077:
            raise SSHTransportError("SSH known-host pin must be an owner-only regular file")
        if metadata.st_size > _MAX_PIN_BYTES:
            raise SSHTransportError("SSH known-host pin exceeds the configured byte limit")
        raw = _read_bounded(
            descriptor,
            _MAX_PIN_BYTES,
            overflow_message="SSH known-host pin exceeds the configured byte limit",
        )
    except SSHTransportError:
        raise
    except (OSError, SecureDirectoryError) as err:
        raise SSHTransportError("SSH known-host pin cannot be opened securely") from err
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        if parent_descriptor >= 0:
            os.close(parent_descriptor)

    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as err:
        raise SSHTransportError("SSH known-host pin is malformed") from err
    lines = [line for line in text.splitlines() if line.strip()]
    if len(lines) != 1 or lines[0].lstrip().startswith(("#", "@")):
        raise SSHTransportError("SSH known-host pin must contain exactly one literal entry")
    fields = lines[0].split()
    if len(fields) != 3:
        raise SSHTransportError("SSH known-host pin is malformed")
    host_field, algorithm, encoded_key = fields
    if (
        host_field != _expected_known_host(endpoint)
        or any(marker in host_field for marker in (",", "*", "?", "|"))
        or algorithm not in _HOST_KEY_ALGORITHMS
    ):
        raise SSHTransportError("SSH known-host pin does not match the configured endpoint")
    try:
        decoded_key = base64.b64decode(encoded_key, validate=True)
    except (binascii.Error, ValueError) as err:
        raise SSHTransportError("SSH known-host pin is malformed") from err
    if not decoded_key:
        raise SSHTransportError("SSH known-host pin is malformed")
    return f"{host_field} {algorithm} {encoded_key}\n".encode("ascii"), algorithm


def _read_bounded(descriptor: int, limit: int, *, overflow_message: str) -> bytes:
    chunks = bytearray()
    while True:
        chunk = os.read(descriptor, min(_READ_CHUNK, limit + 1 - len(chunks)))
        if not chunk:
            return bytes(chunks)
        chunks.extend(chunk)
        if len(chunks) > limit:
            raise SSHTransportError(overflow_message)


def _decode_endpoint_inventory(raw: bytes) -> object:
    try:
        decoded = raw.decode("utf-8")
        return json.loads(
            decoded,
            object_pairs_hook=_strict_inventory_json_object,
            parse_constant=_reject_inventory_json_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as err:
        raise SSHTransportError("SSH endpoint inventory is not valid JSON") from err


def _strict_inventory_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    value: dict[str, object] = {}
    for key, item in pairs:
        if key in value:
            raise SSHTransportError("SSH endpoint inventory is not valid JSON")
        value[key] = item
    return value


def _reject_inventory_json_constant(_value: str) -> object:
    raise SSHTransportError("SSH endpoint inventory is not valid JSON")


def _require_posix_controls() -> None:
    required_flags = ("O_DIRECTORY", "O_NOFOLLOW")
    if os.name != "posix" or any(not hasattr(os, name) for name in required_flags):
        raise SSHTransportError("SSH transport requires POSIX filesystem controls")

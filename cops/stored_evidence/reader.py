"""Read-only authentication of existing owner-only content-addressed evidence."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from cops.evidence.canonical import canonical
from cops.evidence.filesystem import SecureDirectoryError, open_directory_no_symlinks

from .laboratory import LaboratoryGateError

_SAFE_KIND = re.compile(r"[^a-z0-9_-]+")
_SHA256 = re.compile(r"[0-9a-f]{64}")


class LaboratoryEvidenceStore:
    """Read authenticated JSON from an existing protected evidence directory."""

    def __init__(self, directory: Path | str) -> None:
        candidate = Path(directory)
        if not candidate.is_absolute():
            raise LaboratoryGateError("laboratory evidence directory path must be absolute")
        self.directory = Path(os.path.abspath(os.fspath(candidate)))
        descriptor = self._open_checked_directory()
        os.close(descriptor)

    def _open_checked_directory(self) -> int:
        """Open and validate the destination while retaining its directory handle."""
        descriptor = -1
        try:
            descriptor = open_directory_no_symlinks(self.directory)
            directory_stat = os.fstat(descriptor)
            if hasattr(os, "geteuid") and directory_stat.st_uid != os.geteuid():
                raise LaboratoryGateError("laboratory evidence directory must be owned by the operator")
            if stat.S_IMODE(directory_stat.st_mode) & 0o077:
                raise LaboratoryGateError("laboratory evidence directory must be owner-only")
            return descriptor
        except (OSError, SecureDirectoryError) as err:
            if descriptor >= 0:
                os.close(descriptor)
            raise LaboratoryGateError("cannot protect laboratory evidence directory") from err
        except Exception:
            if descriptor >= 0:
                os.close(descriptor)
            raise

    def _validate_directory_binding(self, descriptor: int) -> None:
        """Require the configured path to still name the held directory."""
        held = os.fstat(descriptor)
        try:
            current = os.stat(self.directory, follow_symlinks=False)
        except OSError as err:
            raise LaboratoryGateError("laboratory evidence directory changed during read") from err
        if not stat.S_ISDIR(current.st_mode) or current.st_dev != held.st_dev or current.st_ino != held.st_ino:
            raise LaboratoryGateError("laboratory evidence directory changed during read")

    @staticmethod
    def _validate_file(descriptor: int) -> os.stat_result:
        file_stat = os.fstat(descriptor)
        if not stat.S_ISREG(file_stat.st_mode):
            raise LaboratoryGateError("laboratory evidence must be a regular file")
        if hasattr(os, "geteuid") and file_stat.st_uid != os.geteuid():
            raise LaboratoryGateError("laboratory evidence must be owned by the operator")
        if stat.S_IMODE(file_stat.st_mode) & 0o077:
            raise LaboratoryGateError("laboratory evidence must be owner-only")
        return file_stat

    @staticmethod
    def _read_all(descriptor: int) -> bytes:
        chunks: list[bytes] = []
        while True:
            chunk = os.read(descriptor, 64 * 1024)
            if not chunk:
                return b"".join(chunks)
            chunks.append(chunk)
            if sum(map(len, chunks)) > 4 * 1024 * 1024:
                raise LaboratoryGateError("laboratory evidence exceeds the byte limit")

    def resolve(self, reference: Mapping[str, Any]) -> Path:
        """Resolve a validated content-addressed reference under this store."""
        kind = reference.get("kind")
        path = reference.get("path")
        digest = reference.get("sha256")
        if (
            not isinstance(kind, str)
            or not kind
            or _SAFE_KIND.sub("-", kind.lower()).strip("-") != kind
            or not isinstance(digest, str)
            or _SHA256.fullmatch(digest) is None
            or not isinstance(path, str)
            or path != f"{kind}-{digest}.json"
        ):
            raise LaboratoryGateError("invalid laboratory evidence reference")
        return self.directory / path

    def read_json(self, reference: Mapping[str, Any]) -> Any:
        """Read and authenticate canonical content-addressed evidence bytes."""
        path = self.resolve(reference)
        directory_descriptor = self._open_checked_directory()
        descriptor = -1
        try:
            descriptor = os.open(
                path.name,
                os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
                dir_fd=directory_descriptor,
            )
            metadata = self._validate_file(descriptor)
            if metadata.st_size > 4 * 1024 * 1024:
                raise LaboratoryGateError("laboratory evidence exceeds the byte limit")
            raw = self._read_all(descriptor)
            self._validate_directory_binding(directory_descriptor)
        except (OSError, LaboratoryGateError) as err:
            raise LaboratoryGateError("cannot safely read laboratory evidence") from err
        finally:
            if descriptor >= 0:
                os.close(descriptor)
            os.close(directory_descriptor)
        if hashlib.sha256(raw).hexdigest() != reference.get("sha256") or len(raw) != reference.get("byte_length"):
            raise LaboratoryGateError("laboratory evidence digest or length does not match its reference")
        try:
            value = json.loads(raw.decode("utf-8"))
        except (UnicodeError, ValueError) as err:
            raise LaboratoryGateError("laboratory evidence is not valid JSON") from err
        if canonical(value) != raw:
            raise LaboratoryGateError("laboratory evidence is not canonically encoded")
        return value

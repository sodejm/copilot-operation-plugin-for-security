"""Saved inert evidence is authenticated locally without a recorder or worker."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from cops.evidence.canonical import canonical
from cops.stored_evidence.laboratory import LaboratoryGateError
from cops.stored_evidence.reader import LaboratoryEvidenceStore


def fixture_store(tmp_path: Path):
    directory = tmp_path.resolve() / "evidence"
    directory.mkdir(mode=0o700)
    raw = canonical({"tool": "inert", "stdout": "synthetic output"})
    digest = hashlib.sha256(raw).hexdigest()
    path = directory / f"output-{digest}.json"
    path.write_bytes(raw)
    path.chmod(0o600)
    reference = {"kind": "output", "sha256": digest, "byte_length": len(raw), "path": path.name}
    return LaboratoryEvidenceStore(directory), reference, path


def test_saved_inert_reader_authenticates_existing_bytes_without_mutation(tmp_path):
    reader, reference, path = fixture_store(tmp_path)
    before = path.stat()
    assert reader.read_json(reference) == {"tool": "inert", "stdout": "synthetic output"}
    after = path.stat()
    assert (before.st_ino, before.st_mtime_ns, before.st_size) == (after.st_ino, after.st_mtime_ns, after.st_size)
    assert not hasattr(reader, "record_step_output")
    assert not hasattr(reader, "write_json")


def test_saved_inert_reader_rejects_replaced_file_without_deleting_it(tmp_path):
    reader, reference, path = fixture_store(tmp_path)
    path.unlink()
    path.write_bytes(b"replacement")
    path.chmod(0o600)
    with pytest.raises(LaboratoryGateError):
        reader.read_json(reference)
    assert path.read_bytes() == b"replacement"


def test_saved_inert_reader_rejects_replaced_directory_without_modifying_either(tmp_path):
    reader, reference, path = fixture_store(tmp_path)
    original = reader.directory.with_name("original")
    reader.directory.rename(original)
    reader.directory.symlink_to(original, target_is_directory=True)
    with pytest.raises(LaboratoryGateError):
        reader.read_json(reference)
    assert (original / path.name).exists()
    assert reader.directory.is_symlink()

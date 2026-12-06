"""Offline regression checks for the extracted historical evidence verifiers."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import replace
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cops.diagnostics.prerequisites import TestedMatrix as Prerequisites
from cops.diagnostics.prerequisites import version_ge
from cops.evidence.canonical import canonical
from cops.evidence.filesystem import SecureDirectoryError, open_directory_no_symlinks
from cops.stored_evidence.laboratory import (
    LaboratoryGateError,
    LaboratoryObservation,
    LaboratoryObservationTrustStore,
    verify_receipt_signature,
)
from cops.stored_evidence.reader import LaboratoryEvidenceStore


def protected_dir(tmp_path: Path) -> Path:
    directory = tmp_path.resolve() / "evidence"
    directory.mkdir(mode=0o700)
    return directory


def stored_json(directory: Path, value: object, *, raw: bytes | None = None) -> tuple[dict, Path]:
    content = canonical(value) if raw is None else raw
    digest = hashlib.sha256(content).hexdigest()
    name = f"observation-{digest}.json"
    path = directory / name
    path.write_bytes(content)
    path.chmod(0o600)
    return {"kind": "observation", "path": name, "sha256": digest, "byte_length": len(content)}, path


def test_saved_evidence_authenticates_content_without_write_api(tmp_path: Path) -> None:
    directory = protected_dir(tmp_path)
    reference, path = stored_json(directory, {"result": "inconclusive"})
    reader = LaboratoryEvidenceStore(directory)
    assert reader.read_json(reference) == {"result": "inconclusive"}
    assert not hasattr(reader, "write_json")
    path.write_bytes(canonical({"result": "pass"}))
    with pytest.raises(LaboratoryGateError, match="digest or length"):
        reader.read_json(reference)


@pytest.mark.parametrize("failure", ["noncanonical", "symlink", "public", "fifo", "traversal", "oversize"])
def test_saved_evidence_rejects_unsafe_input(tmp_path: Path, failure: str) -> None:
    directory = protected_dir(tmp_path)
    reference, path = stored_json(directory, {"value": 1})
    reader = LaboratoryEvidenceStore(directory)
    if failure == "noncanonical":
        reference, path = stored_json(directory, {"value": 1}, raw=b'{ "value": 1 }')
    elif failure == "symlink":
        original = path.with_suffix(".saved")
        path.rename(original)
        path.symlink_to(original)
    elif failure == "public":
        path.chmod(0o644)
    elif failure == "fifo":
        path.unlink()
        os.mkfifo(path, mode=0o600)
    elif failure == "traversal":
        reference["path"] = "../" + reference["path"]
    elif failure == "oversize":
        path.write_bytes(b"x" * (4 * 1024 * 1024 + 1))
    with pytest.raises(LaboratoryGateError):
        reader.read_json(reference)


def test_evidence_readers_never_create_directories_or_follow_parent_symlinks(tmp_path: Path) -> None:
    root = tmp_path.resolve()
    missing = root / "missing"
    with pytest.raises(LaboratoryGateError):
        LaboratoryEvidenceStore(missing)
    assert not missing.exists()
    directory = protected_dir(tmp_path)
    link = root / "linked"
    link.symlink_to(directory, target_is_directory=True)
    with pytest.raises(SecureDirectoryError):
        open_directory_no_symlinks(link)
    directory.chmod(0o755)
    with pytest.raises(LaboratoryGateError):
        LaboratoryEvidenceStore(directory)


def test_saved_observation_signature_binds_every_field_and_worker(tmp_path: Path) -> None:
    # Disposable synthetic key material; no real operator key or live operation.
    key = Ed25519PrivateKey.generate()
    observation = LaboratoryObservation(
        environment_id="fixture",
        worker_identity="worker-fixture",
        request_nonce="a" * 64,
        isolation_type="synthetic",
        network_isolated=True,
        egress_restricted=True,
        canary_digest="b" * 64,
        baseline_digest="c" * 64,
        observed_at="2020-01-01T00:00:00Z",
        key_id="fixture-key",
        signature="",
    )
    observation = replace(observation, signature=key.sign(canonical(observation.unsigned())).hex())
    trust_path = tmp_path.resolve() / "trust.json"
    trust_path.write_text(
        json.dumps(
            {
                "schema_version": "cops.laboratory-observation-trust-store/v1",
                "keys": [
                    {
                        "worker_identity": "worker-fixture",
                        "key_id": "fixture-key",
                        "algorithm": "ed25519",
                        "public_key_hex": key.public_key().public_bytes_raw().hex(),
                    }
                ],
            }
        )
    )
    trust_path.chmod(0o600)
    store = LaboratoryObservationTrustStore.from_file(trust_path)
    verify_receipt_signature(observation, trust_store=store, worker_identity="worker-fixture")
    for tampered in (replace(observation, network_isolated=False), replace(observation, worker_identity="other")):
        with pytest.raises(LaboratoryGateError):
            verify_receipt_signature(tampered, trust_store=store, worker_identity="worker-fixture")
    with pytest.raises(LaboratoryGateError, match="verified owner-provisioned"):
        verify_receipt_signature(
            observation, trust_store=LaboratoryObservationTrustStore(dict(store.keys)), worker_identity="worker-fixture"
        )


def test_offline_prerequisites_do_not_require_scanners_or_container_runtimes() -> None:
    assert Prerequisites().tool_minimum_versions == {"python3": "3.14.0"}
    assert version_ge("v3.14.1+local", "3.14")
    assert not version_ge("3.13.9", "3.14")

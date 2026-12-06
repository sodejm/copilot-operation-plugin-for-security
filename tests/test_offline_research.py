"""Static reading of saved offline-research profiles, without staging or execution."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest

from cops.contracts import ActionPlan, ContractError
from cops.evidence.canonical import digest, utc_now
from cops.evidence.filesystem import SecureDirectoryError, open_directory_no_symlinks, same_directory_identity

WORKER_ID = "worker-offline-test"
INVENTORY = {"worker_identity": WORKER_ID, "tools": {"inert": "0.7.0"}}


def _profile(source: Path) -> dict:
    return {
        "profile": "offline-research",
        "version": "v1",
        "worker_identity": WORKER_ID,
        "worker_inventory_sha256": digest(INVENTORY),
        "corpora": [
            {
                "name": "sample",
                "path": str(source),
                "sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
            }
        ],
        "isolation_attestation": {"digest": "a" * 64, "observed_at": utc_now()},
    }


def _plan(
    profile: dict,
    *,
    target: str = "local:sample",
    operations: list[dict] | None = None,
    credentials: list[str] | None = None,
    egress: bool = False,
) -> ActionPlan:
    return ActionPlan.create(
        plan_id="plan-offline-test",
        engagement_id="eng-offline-test",
        scenario_id="scen-offline-test",
        target=target,
        specialist_id="cops-offline-specialist",
        operations=operations
        or [
            {
                "step_id": "step-1",
                "tool": "inert",
                "tool_version": "0.7.0",
                "action": "print_status",
                "arguments": {},
                "timeout_seconds": 10,
            }
        ],
        limits={"max_duration_seconds": 30, "max_output_bytes": 4096, "egress_allowed": egress},
        credential_references=credentials or [],
        created_at=utc_now(),
        platform_prerequisites=["linux"],
        offline_research=profile,
    )


def test_saved_profile_is_digest_bound_and_round_trips(tmp_path):
    source = tmp_path.resolve() / "sample.txt"
    source.write_bytes(b"synthetic local corpus")
    plan = _plan(_profile(source))
    assert ActionPlan.from_dict(plan.to_dict()).to_dict() == plan.to_dict()
    altered = plan.to_dict()
    altered["offline_research"]["corpora"][0]["sha256"] = "0" * 64
    with pytest.raises(ContractError):
        ActionPlan.from_dict(altered)


def test_saved_array_arguments_survive_freezing(tmp_path):
    source = tmp_path.resolve() / "sample.txt"
    source.write_bytes(b"fixture")
    plan = _plan(
        _profile(source),
        operations=[
            {
                "step_id": "step-1",
                "tool": "inert",
                "tool_version": "0.7.0",
                "action": "print_status",
                "arguments": [],
                "timeout_seconds": 10,
            }
        ],
    )
    assert plan.operations[0]["arguments"] == ()
    assert ActionPlan.from_dict(plan.to_dict()).operations[0]["arguments"] == ()


def test_local_directory_identity_detects_replacement_without_creating_paths(tmp_path):
    root = tmp_path.resolve()
    source = root / "corpus"
    source.mkdir()
    held = open_directory_no_symlinks(source)
    try:
        reopened = open_directory_no_symlinks(source)
        try:
            assert same_directory_identity(reopened, held)
        finally:
            os.close(reopened)
        source.rename(root / "original")
        source.mkdir()
        replaced = open_directory_no_symlinks(source)
        try:
            assert not same_directory_identity(replaced, held)
        finally:
            os.close(replaced)
    finally:
        os.close(held)
    missing = root / "missing"
    with pytest.raises(SecureDirectoryError):
        open_directory_no_symlinks(missing)
    assert not missing.exists()


def test_local_directory_reader_rejects_traversal_and_symlink_components(tmp_path):
    root = tmp_path.resolve()
    target = root / "corpus"
    target.mkdir()
    linked = root / "linked"
    linked.symlink_to(target, target_is_directory=True)
    for candidate in (linked, linked / "child", target / ".."):
        with pytest.raises(SecureDirectoryError):
            open_directory_no_symlinks(candidate)

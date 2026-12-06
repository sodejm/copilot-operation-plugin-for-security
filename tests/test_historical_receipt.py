"""Exercise the read-only retest verifier against synthetic persisted evidence."""

import pytest

from cops.reporting.retest_execution import (
    RetestExecutionEvidenceError,
    verify_retest_execution_evidence_reference,
)
from tests.historical_receipt_fixtures import create_saved_receipt, save_evidence, write_private


@pytest.fixture
def saved_receipt(tmp_path):
    return create_saved_receipt(tmp_path)


def test_signed_saved_receipt_remains_reviewable_offline(saved_receipt):
    bundle, _, verification = saved_receipt
    store = verification["evidence_store"]
    reference = save_evidence(store.directory, "retest-execution", bundle)

    review = verify_retest_execution_evidence_reference(reference, **verification)

    assert review.finding_id == "find-fixture"
    assert review.asset_id == "fixture-asset"
    assert review.result_id == "res-fixture"
    assert review.outcome == "candidate_fixed"
    assert review.evidence_digest == reference["sha256"]
    assert review.closure_status == "blocked"
    assert review.independent_review_required


@pytest.mark.parametrize(
    ("difference", "message"),
    [
        ("authorization", "authorization signature verification failed"),
        ("attestation", "remote response attestation verification failed"),
        ("observation", "laboratory receipt signature or payload is invalid"),
        ("terminal anchor", "independently trusted terminal anchor"),
        ("replay", "prior-consumption ledger snapshot"),
        ("sidecar", "laboratory evidence digest or length does not match"),
    ],
)
def test_signed_saved_receipt_rejects_mismatches(saved_receipt, difference, message):
    bundle, sidecars, verification = saved_receipt
    store = verification["evidence_store"]
    if difference == "authorization":
        bundle["authorization"]["signature_digest"] = "0" * 64
    elif difference == "attestation":
        bundle["supervisor_exchange"]["response_payload"]["attestation"]["mac"] = "0" * 64
    elif difference == "observation":
        bundle["observation"]["signature"] = "0" * 128
    elif difference == "terminal anchor":
        verification["trusted_terminal_journal_record_digest"] = "0" * 64
    elif difference == "replay":
        verification["previously_consumed_authorization_ids"] = [bundle["authorization"]["authorization_id"]]
    elif difference == "sidecar":
        write_private(store.directory / sidecars[-1]["path"], b"{}")
    reference = save_evidence(store.directory, "retest-execution", bundle)

    with pytest.raises(RetestExecutionEvidenceError) as err:
        verify_retest_execution_evidence_reference(reference, **verification)

    assert message in str(err.value.__cause__)

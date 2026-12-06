import pytest

from cops.assessments import assess


@pytest.mark.parametrize(
    "artifacts,expected_codes",
    [
        ([], []),
        (
            [{"artifact_id": "missing", "kind": "python_source", "content": "def broken("}],
            ["python_source_insufficient_evidence"],
        ),
    ],
)
def test_missing_or_invalid_scanner_evidence_remains_insufficient(artifacts, expected_codes) -> None:
    report = assess("application_security", artifacts, as_of="2026-10-18T00:00:00Z")
    assert report["readiness"] == "insufficient_evidence"
    assert sorted(report["finding_codes"].values()) == expected_codes

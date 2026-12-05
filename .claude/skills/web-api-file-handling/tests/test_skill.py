"""Skill contract tests for web-api-file-handling."""

from __future__ import annotations

import unittest

from cops.web_api import (
    FileBoundaryCase,
    FileBoundaryType,
    FileOutcome,
    OfflineSyntheticWebDispatcher,
    ReplayPolicy,
    assess_file_handling,
)


class TestWebApiFileHandlingSkill(unittest.TestCase):
    def test_synthetic_canary_and_cleanup(self) -> None:
        disp = OfflineSyntheticWebDispatcher()
        disp.register("GET", "https://api.local/download?file=../../canary.txt", status_code=200, body="COPS-FILE-CANARY")
        disp.register("DELETE", "https://api.local/uploads/test.txt", status_code=204, body="")

        report = assess_file_handling(
            cases=[
                FileBoundaryCase(
                    case_id="f1",
                    boundary_type=FileBoundaryType.PATH_TRAVERSAL,
                    method="GET",
                    url="https://api.local/download",
                    upload_artifact_name="test.txt",
                    cleanup_url="https://api.local/uploads/test.txt",
                )
            ],
            policy=ReplayPolicy(allowed_hosts=frozenset({"api.local"}), allowed_identities=frozenset({"tester"})),
            dispatcher=disp,
        )
        self.assertEqual(report.findings[0].outcome, FileOutcome.CONFIRMED)
        self.assertTrue(report.findings[0].artifact_cleanup_verified)
        self.assertFalse(report.findings[0].unrelated_content_collected)


if __name__ == "__main__":
    unittest.main()

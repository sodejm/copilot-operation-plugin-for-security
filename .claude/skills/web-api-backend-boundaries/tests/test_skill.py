"""Skill contract tests for web-api-backend-boundaries."""

from __future__ import annotations

import unittest

from cops.web_api import (
    BackendBoundaryCase,
    BackendBoundaryType,
    BackendOutcome,
    FrontendBackendTopology,
    OfflineSyntheticWebDispatcher,
    ReplayPolicy,
    assess_backend_boundaries,
)


class TestWebApiBackendBoundariesSkill(unittest.TestCase):
    def test_ssrf_scope_denial_and_correlated_probe(self) -> None:
        disp = OfflineSyntheticWebDispatcher()
        disp.register(
            "GET",
            "https://app.local/fetch?target=https%3A//internal.local/health",
            status_code=200,
            body="corr-123",
        )
        disp.register("GET", "https://app.local/fetch", status_code=200, body="clean")
        report = assess_backend_boundaries(
            topology=FrontendBackendTopology(frontend_host="app.local", backend_host="internal.local"),
            cases=[
                BackendBoundaryCase("b1", BackendBoundaryType.SSRF, "GET", "https://app.local/fetch", "corr-123", callback_or_backend_url="http://169.254.169.254/latest/meta-data/"),
                BackendBoundaryCase("b2", BackendBoundaryType.SSRF, "GET", "https://app.local/fetch", "corr-123", callback_or_backend_url="https://internal.local/health"),
            ],
            policy=ReplayPolicy(allowed_hosts=frozenset({"app.local"}), allowed_identities=frozenset({"tester"})),
            dispatcher=disp,
        )
        self.assertEqual(report.findings[0].outcome, BackendOutcome.DENIED_OUT_OF_SCOPE)
        self.assertEqual(report.findings[1].outcome, BackendOutcome.CONFIRMED)


if __name__ == "__main__":
    unittest.main()

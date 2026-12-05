"""Skill contract tests for web-api-interpreter-boundaries."""

from __future__ import annotations

import unittest

from cops.web_api import (
    CanaryProbe,
    InjectionOutcome,
    InterpreterBoundaryType,
    OfflineSyntheticWebDispatcher,
    ReplayPolicy,
    assess_injection_boundaries,
)


class TestWebApiInterpreterBoundariesSkill(unittest.TestCase):
    def test_canary_proof_and_anomaly_rejection(self) -> None:
        disp = OfflineSyntheticWebDispatcher()
        disp.register("GET", "https://api.local/render?tpl=%7B%7B7%2A7%7D%7D", status_code=200, body="Result: 49")
        disp.register("GET", "https://api.local/render?tpl=hello", status_code=200, body="Result: hello")
        disp.register("GET", "https://api.local/search?q=%27", status_code=500, body="Internal Error")
        disp.register("GET", "https://api.local/search?q=safe", status_code=200, body="ok")

        report = assess_injection_boundaries(
            probes=[
                CanaryProbe("p1", InterpreterBoundaryType.SSTI, "GET", "https://api.local/render", "tpl", "{{7*7}}", "49", "hello"),
                CanaryProbe("p2", InterpreterBoundaryType.SQL_INJECTION, "GET", "https://api.local/search", "q", "'", "CANARY_SQL", "safe"),
            ],
            policy=ReplayPolicy(allowed_hosts=frozenset({"api.local"}), allowed_identities=frozenset({"tester"})),
            dispatcher=disp,
            app_version="1.2.3",
        )
        self.assertEqual(report.findings[0].outcome, InjectionOutcome.CONFIRMED)
        self.assertEqual(report.findings[1].outcome, InjectionOutcome.UNVERIFIED_ANOMALY)


if __name__ == "__main__":
    unittest.main()

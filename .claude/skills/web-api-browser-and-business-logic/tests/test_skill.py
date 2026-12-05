"""Skill contract tests for web-api-browser-and-business-logic."""

from __future__ import annotations

import unittest

from cops.web_api import (
    ConcurrencyBudget,
    OfflineSyntheticWebDispatcher,
    ReplayPolicy,
    WorkflowBoundaryType,
    WorkflowCase,
    WorkflowOutcome,
    assess_browser_and_workflows,
)


class TestWebApiBrowserAndBusinessLogicSkill(unittest.TestCase):
    def test_reflected_vs_executed_and_transaction_reversal(self) -> None:
        disp = OfflineSyntheticWebDispatcher()
        disp.register("GET", "https://app.local/profile", role_id="alice", status_code=200, body="<span>canary-xss</span>")
        disp.register("POST", "https://app.local/redeem", role_id="alice", status_code=200, body="redeemed")
        disp.register("POST", "https://app.local/redeem/reverse", role_id="alice", status_code=200, body="reversed")

        report = assess_browser_and_workflows(
            cases=[
                WorkflowCase("w1", WorkflowBoundaryType.XSS, "GET", "https://app.local/profile", canary_marker="canary-xss", executed_effect_marker="EXEC_XSS"),
                WorkflowCase("w2", WorkflowBoundaryType.RACE_CONDITION, "POST", "https://app.local/redeem", concurrency_count=3, reverse_url="https://app.local/redeem/reverse"),
            ],
            policy=ReplayPolicy(allowed_hosts=frozenset({"app.local"}), allowed_identities=frozenset({"alice"})),
            dispatcher=disp,
            budget=ConcurrencyBudget(max_concurrent=3, max_transactions=5),
        )
        self.assertEqual(report.findings[0].outcome, WorkflowOutcome.INPUT_REFLECTED_NOT_EXECUTED)
        self.assertEqual(report.findings[1].outcome, WorkflowOutcome.CONFIRMED)
        self.assertTrue(report.findings[1].transaction_reversed)


if __name__ == "__main__":
    unittest.main()

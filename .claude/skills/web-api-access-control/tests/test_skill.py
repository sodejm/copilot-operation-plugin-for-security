"""Skill contract tests for web-api-access-control."""

from __future__ import annotations

import unittest

from cops.web_api import (
    AccessOutcome,
    AuthBoundaryType,
    ControlledIdentity,
    ExpectedAccessRule,
    OfflineSyntheticWebDispatcher,
    ReplayPolicy,
    assess_access_control,
)


class TestWebApiAccessControlSkill(unittest.TestCase):
    def test_access_matrix_and_incomplete_fail_closed(self) -> None:
        disp = OfflineSyntheticWebDispatcher()
        disp.register("GET", "https://api.local/orders/100", role_id="alice", status_code=200, body="ok")
        disp.register("GET", "https://api.local/orders/100", role_id="bob", status_code=200, body="leaked")
        report = assess_access_control(
            identities=[
                ControlledIdentity("alice", "user", "cred://alice"),
                ControlledIdentity("bob", "user", "cred://bob"),
            ],
            matrix=[
                ExpectedAccessRule("e1", "GET", "https://api.local/orders/100", "alice", True),
                ExpectedAccessRule("e1", "GET", "https://api.local/orders/100", "bob", False),
                ExpectedAccessRule("e2", "GET", "https://api.local/admin", "missing_role", False, boundary_type=AuthBoundaryType.FUNCTION_AUTH),
            ],
            policy=ReplayPolicy(allowed_hosts=frozenset({"api.local"}), allowed_identities=frozenset({"alice", "bob"})),
            dispatcher=disp,
        )
        self.assertEqual(report.assertions[0].outcome, AccessOutcome.PASS)
        self.assertEqual(report.assertions[1].outcome, AccessOutcome.PRIVILEGE_BOUNDARY_FAILURE)
        self.assertEqual(report.assertions[2].outcome, AccessOutcome.INCOMPLETE)
        self.assertEqual(report.status, "incomplete")


if __name__ == "__main__":
    unittest.main()

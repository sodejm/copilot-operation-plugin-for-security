"""Check that adoption and maintenance requirements stay in the governing docs."""

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONSTITUTION = ROOT / ".specify/memory/constitution.md"
AGENT_CONTRACT = ROOT / "docs/AGENT_CONTRACT.md"


class MaintenancePolicyTests(unittest.TestCase):
    def assert_policy_includes(self, path: Path, *requirements: str) -> None:
        policy = " ".join(path.read_text(encoding="utf-8").split())
        for requirement in requirements:
            with self.subTest(document=path.relative_to(ROOT), requirement=requirement):
                self.assertIn(requirement, policy)

    def test_adoption_and_dependency_reviews_are_required(self):
        self.assert_policy_includes(
            CONSTITUTION,
            "Adopt standardized post-quantum cryptography",
            "review all dependencies at least monthly",
            "Fix breaking changes in the same update",
        )
        self.assert_policy_includes(
            AGENT_CONTRACT,
            "supported peers or verifiers",
            "direct and transitive dependencies",
            "regression unit tests",
        )

    def test_compatibility_exceptions_require_explicit_follow_up(self):
        self.assert_policy_includes(
            CONSTITUTION,
            "Prohibit silent downgrade",
            "document deferred upgrades",
        )
        self.assert_policy_includes(
            AGENT_CONTRACT,
            "test negotiation or verification",
            "owner and next review date",
            "Keep the last compatible version",
        )

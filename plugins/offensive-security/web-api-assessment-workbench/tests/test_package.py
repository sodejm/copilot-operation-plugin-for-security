"""Offline package tests for web-api-assessment-workbench."""

from __future__ import annotations

import unittest

from cops.web_api import OfflineSyntheticWebDispatcher, ReplayPolicy, ReplayRequest, BoundedReplayer


class TestWebApiPackage(unittest.TestCase):
    def test_offline_bounded_replay(self) -> None:
        disp = OfflineSyntheticWebDispatcher()
        disp.register("GET", "https://api.demo.local/health", status_code=200, body="ok")
        replayer = BoundedReplayer(
            policy=ReplayPolicy(allowed_hosts=frozenset({"api.demo.local"}), allowed_identities=frozenset({"alice"})),
            dispatcher=disp,
        )
        tx = replayer.replay_batch([ReplayRequest("r1", "GET", "https://api.demo.local/health", role_id="alice")])
        self.assertEqual(tx.status, "completed")
        self.assertEqual(tx.requests_executed, 1)


if __name__ == "__main__":
    unittest.main()

"""Skill contract tests for web-api-inventory-and-replay."""

from __future__ import annotations

import unittest

from cops.web_api import (
    BoundedReplayer,
    OfflineSyntheticWebDispatcher,
    ProtocolType,
    ReplayPolicy,
    ReplayRequest,
    import_har,
)


class TestWebApiInventoryAndReplaySkill(unittest.TestCase):
    def test_har_import_and_bounded_replay(self) -> None:
        har = {
            "log": {
                "entries": [
                    {
                        "_role_id": "alice",
                        "request": {
                            "method": "GET",
                            "url": "https://api.corp.local/users/42?token=secret123",
                            "headers": [{"name": "Authorization", "value": "Bearer super-secret-jwt"}],
                        },
                        "response": {"status": 200, "headers": []},
                    }
                ]
            }
        }
        inv = import_har(har, app_name="corp-api")
        self.assertEqual(len(inv.endpoints), 1)
        self.assertEqual(inv.endpoints[0].normalized_path, "/users/{id}")
        self.assertGreaterEqual(inv.redacted_credentials_count, 2)
        self.assertNotIn("super-secret-jwt", str(inv.to_dict()))
        self.assertNotIn("secret123", str(inv.to_dict()))

        dispatcher = OfflineSyntheticWebDispatcher()
        dispatcher.register("GET", "https://api.corp.local/users/42", status_code=200, body='{"user":"alice"}')
        replayer = BoundedReplayer(
            policy=ReplayPolicy(allowed_hosts=frozenset({"api.corp.local"}), allowed_identities=frozenset({"alice"})),
            dispatcher=dispatcher,
        )
        tx = replayer.replay_batch(
            [ReplayRequest(request_id="r1", method="GET", url="https://api.corp.local/users/42", protocol=ProtocolType.HTTPS, role_id="alice")]
        )
        self.assertEqual(tx.status, "completed")
        self.assertEqual(tx.requests_executed, 1)
        self.assertEqual(tx.records[0]["status_code"], 200)


if __name__ == "__main__":
    unittest.main()

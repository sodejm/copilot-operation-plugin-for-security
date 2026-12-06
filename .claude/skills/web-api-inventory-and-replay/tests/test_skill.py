"""Offline inventory tests for the retained Web API contributor skill."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT))
from cops.web_api.importer import import_openapi, import_raw_http  # noqa: E402
from cops.web_api.models import ApiInventory  # noqa: E402


class TestWebInventorySkill(unittest.TestCase):
    def test_inventory_roundtrip_and_redaction(self):
        inventory = import_raw_http(
            "GET /private HTTP/1.1\r\nHost: api.example.test\r\nAuthorization: Bearer fixture-private-token\r\n\r\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "inventory.json"
            inventory.save(path)
            self.assertNotIn("fixture-private-token", path.read_text())
            self.assertEqual(ApiInventory.load(path).to_dict(), inventory.to_dict())

    def test_spec_is_read_without_requests(self):
        inventory = import_openapi(
            {
                "openapi": "3.0.0",
                "info": {"title": "Fixture", "version": "1"},
                "servers": [{"url": "https://api.example.test"}],
                "paths": {"/health": {"get": {"responses": {"200": {"description": "OK"}}}}},
            }
        )
        self.assertEqual(len(inventory.endpoints), 1)
        self.assertIn("api.example.test", inventory.target_hosts)
        skill = (ROOT / ".agents/skills/web-api-inventory-and-replay/SKILL.md").read_text()
        self.assertIn("retired", skill)
        self.assertNotIn("cops web-api replay", skill)


if __name__ == "__main__":
    unittest.main()

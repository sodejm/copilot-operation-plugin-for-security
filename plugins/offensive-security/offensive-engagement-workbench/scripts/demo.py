#!/usr/bin/env python3
"""Inspect a historical synthetic contract as JSON without planning or execution."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path


def inspect_fixture() -> dict:
    path = Path(__file__).resolve().parents[1] / "fixtures/synthetic/engagement.json"
    raw = path.read_bytes()
    document = json.loads(raw)
    if document.get("schema_version") != "cops.engagement/v1":
        raise ValueError("Unexpected historical fixture schema")
    scope = document["scope"]
    return {
        "status": "passed",
        "mode": "historical-inspection",
        "network_requests": 0,
        "fixture_sha256": hashlib.sha256(raw).hexdigest(),
        "included_target_count": len(scope["included_targets"]),
        "excluded_target_count": len(scope["excluded_targets"]),
        "execution_supported": False,
    }


if __name__ == "__main__":
    print(json.dumps(inspect_fixture(), sort_keys=True))

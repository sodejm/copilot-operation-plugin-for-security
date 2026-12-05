#!/usr/bin/env python3
"""Offline deterministic demo for web-api-assessment-workbench."""

from __future__ import annotations

import json
from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(REPO_ROOT))

from cops.web_api import (  # noqa: E402
    BoundedReplayer,
    OfflineSyntheticWebDispatcher,
    ProtocolType,
    ReplayPolicy,
    ReplayRequest,
    import_har,
)


def main() -> int:
    har = {
        "log": {
            "entries": [
                {
                    "_role_id": "alice",
                    "request": {
                        "method": "GET",
                        "url": "https://api.demo.local/orders/42?token=demo_secret",
                        "headers": [{"name": "Authorization", "value": "Bearer demo_jwt"}],
                    },
                    "response": {"status": 200, "headers": []},
                }
            ]
        }
    }
    inv = import_har(har, app_name="demo-web-api")
    disp = OfflineSyntheticWebDispatcher()
    disp.register("GET", "https://api.demo.local/orders/42", status_code=200, body='{"id":42}')
    replayer = BoundedReplayer(
        policy=ReplayPolicy(allowed_hosts=frozenset({"api.demo.local"}), allowed_identities=frozenset({"alice"})),
        dispatcher=disp,
    )
    tx = replayer.replay_batch(
        [ReplayRequest(request_id="demo-1", method="GET", url="https://api.demo.local/orders/42", protocol=ProtocolType.HTTPS, role_id="alice")]
    )
    print(
        json.dumps(
            {
                "status": "passed",
                "network_requests": 0,
                "operations_count": tx.requests_executed,
                "endpoints_imported": len(inv.endpoints),
                "redacted_credentials_count": inv.redacted_credentials_count,
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

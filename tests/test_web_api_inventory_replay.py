"""Unit tests for E05.01 web/API inventory and bounded replay."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile

from cops.cli import main
from cops.web_api import (
    BoundedReplayer,
    OfflineSyntheticWebDispatcher,
    ProtocolType,
    ReplayBudget,
    ReplayPolicy,
    ReplayRequest,
    import_graphql,
    import_har,
    import_openapi,
    import_websocket_log,
    merge_inventories,
)


def test_graphql_and_websocket_import_and_replay():
    gql = {
        "data": {
            "__schema": {
                "queryType": {"name": "Query"},
                "mutationType": {"name": "Mutation"},
                "subscriptionType": {"name": "Subscription"},
                "types": [
                    {"name": "Query", "fields": [{"name": "viewer"}]},
                    {"name": "Mutation", "fields": [{"name": "updateProfile"}]},
                    {"name": "Subscription", "fields": [{"name": "events"}]},
                ],
            }
        }
    }
    gql_inv = import_graphql(gql, endpoint_url="https://api.corp.local/graphql")
    assert gql_inv.endpoints[0].protocol == ProtocolType.GRAPHQL
    assert "query:viewer" in gql_inv.endpoints[0].graphql_operations
    assert any(u.feature == "graphql_subscription" for u in gql_inv.unsupported_features)

    ws_inv = import_websocket_log(
        {
            "url": "wss://api.corp.local/ws?token=ws_secret",
            "headers": {"Authorization": "Bearer ws_bearer"},
            "messages": [{"opcode": "binary", "data": "AAEC"}],
        }
    )
    assert ws_inv.endpoints[0].protocol == ProtocolType.WEBSOCKET
    assert ws_inv.redacted_credentials_count == 2
    assert any(u.feature == "ws_binary_frame" for u in ws_inv.unsupported_features)

    merged = merge_inventories(gql_inv, ws_inv)
    assert len(merged.endpoints) == 2

    disp = OfflineSyntheticWebDispatcher()
    disp.register(
        "POST",
        "https://api.corp.local/graphql",
        status_code=200,
        body='{"data":{"viewer":{"id":"1"}}}',
    )
    disp.register(
        "GET",
        "wss://api.corp.local/ws",
        status_code=101,
        ws_responses=('{"pong":true}',),
    )
    replayer = BoundedReplayer(
        policy=ReplayPolicy(allowed_hosts=frozenset({"api.corp.local"}), allowed_identities=frozenset({"alice"})),
        budget=ReplayBudget(max_requests=5, max_ws_frames=3),
        dispatcher=disp,
    )
    tx = replayer.replay_batch(
        [
            ReplayRequest(
                request_id="g1",
                method="POST",
                url="https://api.corp.local/graphql",
                protocol=ProtocolType.GRAPHQL,
                role_id="alice",
                graphql_operation="query:viewer",
                body='{"query":"{ viewer { id } }"}',
            ),
            ReplayRequest(
                request_id="w1",
                method="GET",
                url="wss://api.corp.local/ws",
                protocol=ProtocolType.WEBSOCKET,
                role_id="alice",
                ws_messages=('{"ping":1}',),
            ),
            ReplayRequest(
                request_id="blocked-id",
                method="GET",
                url="https://api.corp.local/admin",
                role_id="mallory",
            ),
        ]
    )
    assert tx.requests_executed == 2
    assert len(tx.blocked_attempts) == 1
    assert "mallory" in tx.blocked_attempts[0].reason
    assert tx.records[1]["ws_responses"] == ['{"pong":true}']


def test_cli_web_api_inventory_and_replay():
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        openapi_path = tmp_path / "openapi.json"
        inv_path = tmp_path / "inventory.json"
        openapi_path.write_text(
            json.dumps(
                {
                    "openapi": "3.0.0",
                    "info": {"title": "Demo"},
                    "servers": [{"url": "https://demo.local"}],
                    "paths": {"/health": {"get": {"responses": {"200": {"description": "ok"}}}}},
                }
            ),
            encoding="utf-8",
        )
        rc = main(["web-api", "inventory", "--input", str(openapi_path), "--format", "openapi", "--output", str(inv_path)])
        assert rc == 0
        inv = json.loads(inv_path.read_text(encoding="utf-8"))
        assert inv["endpoints"][0]["normalized_path"] == "/health"

        reqs_path = tmp_path / "reqs.json"
        routes_path = tmp_path / "routes.json"
        tx_path = tmp_path / "tx.json"
        reqs_path.write_text(json.dumps([{"request_id": "r1", "method": "GET", "url": "https://demo.local/health"}]), encoding="utf-8")
        routes_path.write_text(json.dumps([{"method": "GET", "url": "https://demo.local/health", "status_code": 200, "body": "ok"}]), encoding="utf-8")
        rc2 = main(
            [
                "web-api",
                "replay",
                "--requests",
                str(reqs_path),
                "--allowed-hosts",
                "demo.local",
                "--synthetic-routes",
                str(routes_path),
                "--output",
                str(tx_path),
            ]
        )
        assert rc2 == 0
        tx = json.loads(tx_path.read_text(encoding="utf-8"))
        assert tx["status"] == "completed"
        assert tx["records"][0]["status_code"] == 200

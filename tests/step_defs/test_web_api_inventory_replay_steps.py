"""Step definitions for web_api_inventory_replay.feature."""

from __future__ import annotations

import json
from pytest_bdd import given, scenarios, then, when

from cops.web_api import (
    BoundedReplayer,
    OfflineSyntheticWebDispatcher,
    ProtocolType,
    ReplayBudget,
    ReplayPolicy,
    ReplayRequest,
    import_har,
    import_openapi,
)

scenarios("../../specs/features/web_api_inventory_replay.feature")


@given("a HAR capture containing Authorization headers, cookies, and token query parameters", target_fixture="har_data")
def given_har_data():
    return {
        "log": {
            "entries": [
                {
                    "_role_id": "alice",
                    "request": {
                        "method": "GET",
                        "url": "https://app.example.local/api/v1/orders/991?access_token=tok_secret_99",
                        "headers": [
                            {"name": "Authorization", "value": "Bearer jwt_secret_alice"},
                            {"name": "Cookie", "value": "sid=cookie_secret_alice"},
                        ],
                    },
                    "response": {"status": 200, "headers": []},
                }
            ]
        }
    }


@when("the web API importer processes the HAR capture", target_fixture="har_inventory")
def when_import_har(har_data):
    return import_har(har_data, app_name="orders-api")


@then("endpoints are normalized with concrete IDs collapsed")
def then_normalized(har_inventory):
    assert len(har_inventory.endpoints) == 1
    assert har_inventory.endpoints[0].normalized_path == "/api/v1/orders/{id}"


@then("raw credentials are replaced with opaque credential references")
def then_redacted(har_inventory):
    serialized = json.dumps(har_inventory.to_dict())
    assert "jwt_secret_alice" not in serialized
    assert "cookie_secret_alice" not in serialized
    assert "tok_secret_99" not in serialized
    assert har_inventory.redacted_credentials_count == 3
    assert len(har_inventory.roles) == 1
    assert all(c.ref_id.startswith("cred://") for c in har_inventory.roles[0].credential_refs)


@given("an OpenAPI specification with malformed operation entries and unresolved references", target_fixture="openapi_data")
def given_malformed_openapi():
    return {
        "openapi": "3.0.3",
        "info": {"title": "Broken API"},
        "paths": {
            "/items": {
                "get": {
                    "parameters": [{"$ref": "https://external.example/params.json#/ItemParam"}]
                },
                "post": "not-an-object",
            }
        },
    }


@when("the web API importer processes the OpenAPI specification", target_fixture="openapi_inventory")
def when_import_openapi(openapi_data):
    return import_openapi(openapi_data)


@then("warnings and unsupported protocol features are recorded without failing")
def then_warnings_recorded(openapi_inventory):
    assert len(openapi_inventory.warnings) >= 1
    assert any(u.feature == "unresolved_json_ref" for u in openapi_inventory.unsupported_features)


@given("an offline synthetic web dispatcher with two identities and a cross-host redirect", target_fixture="replay_ctx")
def given_replay_ctx():
    disp = OfflineSyntheticWebDispatcher()
    disp.register(
        "GET",
        "https://app.example.local/login",
        role_id="alice",
        status_code=200,
        headers={"Set-Cookie": "session=alice_sess; HttpOnly"},
        body="ok-alice",
    )
    disp.register(
        "GET",
        "https://app.example.local/login",
        role_id="bob",
        status_code=200,
        headers={"Set-Cookie": "session=bob_sess; HttpOnly"},
        body="ok-bob",
    )
    disp.register(
        "GET",
        "https://app.example.local/whoami",
        status_code=200,
        body="whoami",
    )
    disp.register(
        "GET",
        "https://app.example.local/bounce",
        status_code=302,
        headers={"Location": "https://evil.outside.local/steal"},
    )
    return disp


@when("the bounded replayer executes requests for both identities within budget", target_fixture="replay_tx")
def when_replay_batch(replay_ctx):
    replayer = BoundedReplayer(
        policy=ReplayPolicy(
            allowed_hosts=frozenset({"app.example.local"}),
            allowed_identities=frozenset({"alice", "bob"}),
            follow_cross_host_redirects=False,
        ),
        budget=ReplayBudget(max_requests=10, max_redirects=2),
        dispatcher=replay_ctx,
    )
    reqs = [
        ReplayRequest(request_id="r1", method="GET", url="https://app.example.local/login", role_id="alice"),
        ReplayRequest(request_id="r2", method="GET", url="https://app.example.local/login", role_id="bob"),
        ReplayRequest(request_id="r3", method="GET", url="https://app.example.local/whoami", role_id="alice"),
        ReplayRequest(request_id="r4", method="GET", url="https://app.example.local/whoami", role_id="bob"),
        ReplayRequest(request_id="r5", method="GET", url="https://app.example.local/bounce", role_id="alice"),
    ]
    return replayer.replay_batch(reqs), replay_ctx


@then("each identity maintains isolated session cookies")
def then_isolated_cookies(replay_tx):
    _, disp = replay_tx
    alice_whoami = [r for r in disp.dispatched if r.request_id == "r3"][0]
    bob_whoami = [r for r in disp.dispatched if r.request_id == "r4"][0]
    assert alice_whoami.headers.get("Cookie") == "session=alice_sess"
    assert bob_whoami.headers.get("Cookie") == "session=bob_sess"


@then("the cross-host redirect is blocked and recorded in blocked_attempts")
def then_redirect_blocked(replay_tx):
    tx, _ = replay_tx
    assert any("evil.outside.local" in b.url for b in tx.blocked_attempts)

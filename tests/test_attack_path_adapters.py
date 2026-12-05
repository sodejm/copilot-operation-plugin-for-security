"""Unit and loopback/stdio harness tests for optional COPS attack-path adapters."""

from __future__ import annotations

import http.server
import json
import socket
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from cops.connectors import Checkpoint, Limits, Response, collect, preview
from cops.connectors.adapters import (
    READ_ONLY_TOOLS,
    SentinelLogAnalyticsAdapter,
    SplunkHttpsTransport,
    SplunkSearchAdapter,
    WizMcpAdapter,
    validate_read_only_tool,
    validate_splunk_origin,
)
from cops.evidence import EvidenceError, validate_envelope, validate_receipt
from cops.mcp_validation import validate_mcp_configuration

TENANT = "00000000-0000-0000-0000-000000000001"
WORKSPACE = "00000000-0000-0000-0000-000000000002"
CANARY_SECRET = "CANARY_SECRET_DO_NOT_LEAK"


class _Credentials:
    def __init__(self) -> None:
        self.calls = 0

    def headers(self, *, refresh: bool = False) -> dict[str, str]:
        del refresh
        self.calls += 1
        return {"Authorization": f"Bearer {CANARY_SECRET}"}


class _MockTransport:
    def __init__(self, pages: list[dict | Response]) -> None:
        self.pages = list(pages)
        self.requests = []

    def send(self, request, headers, *, timeout, max_bytes):
        del timeout, max_bytes
        assert headers["Authorization"] == f"Bearer {CANARY_SECRET}"
        self.requests.append(request)
        item = self.pages.pop(0)
        if isinstance(item, Response):
            return item
        return Response(200, json.dumps(item).encode("utf-8"))


def test_mcp_json_example_passes_validation_and_has_wiz_mcp():
    example_path = ROOT / ".mcp.json.example"
    doc = json.loads(example_path.read_text(encoding="utf-8"))
    validate_mcp_configuration(doc, ".mcp.json.example", ROOT)
    assert "wiz-mcp" in doc["mcpServers"]
    assert "WIZ_MCP_TOKEN" in json.dumps(doc["mcpServers"]["wiz-mcp"])
    assert "CANARY" not in json.dumps(doc)


def test_sentinel_adapter_bounded_readonly_and_collects_envelopes(tmp_path):
    adapter = SentinelLogAnalyticsAdapter(
        TENANT,
        WORKSPACE,
        "SigninLogs | where UserPrincipalName == 'svc@contoso.com'",
        start_time="2026-09-28T00:00:00Z",
        end_time="2026-09-28T12:00:00Z",
        max_rows=2,
    )
    plan = preview(adapter)
    assert plan["method"] == "POST"
    assert plan["url"] == f"https://api.loganalytics.io/v1/workspaces/{WORKSPACE}/query"
    assert "| take 2" in plan["body"]["query"]
    assert CANARY_SECRET not in json.dumps(plan)

    payload = {
        "tables": [
            {
                "name": "PrimaryResult",
                "columns": [
                    {"name": "TimeGenerated", "type": "datetime"},
                    {"name": "UserPrincipalName", "type": "string"},
                    {"name": "OperationName", "type": "string"},
                    {"name": "CorrelationId", "type": "string"},
                ],
                "rows": [
                    ["2026-09-28T01:00:00Z", "svc@contoso.com", "Sign-in activity", "corr-1"],
                    ["2026-09-28T02:00:00Z", "svc@contoso.com", "Add service principal credentials", "corr-2"],
                    ["2026-09-28T03:00:00Z", "svc@contoso.com", "Ignored third row", "corr-3"],
                ],
            }
        ]
    }
    with Checkpoint(tmp_path / "sentinel") as cp:
        result = collect(adapter, cp, _Credentials(), _MockTransport([payload]), now=lambda: "2026-09-28T12:05:00Z")
    assert len(result.records) == 2
    assert result.receipt["status"] == "partial"
    assert result.receipt["reasons"] == ["record_limit"]
    validate_receipt(result.receipt)
    for rec in result.records:
        validate_envelope(rec)
    assert CANARY_SECRET not in json.dumps(result.records)


@pytest.mark.parametrize(
    "bad_kql",
    [
        ".show tables",
        "// comment\n.drop table SigninLogs",
        "SigninLogs; .alter table Foo",
        "externaldata(x:string)['https://evil.example/a']",
        "SigninLogs | evaluate python(typeof(*), 'import os')",
    ],
)
def test_sentinel_rejects_mutating_or_egress_kql(bad_kql):
    with pytest.raises(EvidenceError, match="read_only_violation"):
        SentinelLogAnalyticsAdapter(
            TENANT,
            WORKSPACE,
            bad_kql,
            start_time="2026-09-28T00:00:00Z",
            end_time="2026-09-28T01:00:00Z",
        )


def test_sentinel_rejects_unapproved_origin():
    with pytest.raises(EvidenceError, match="unsafe_destination"):
        SentinelLogAnalyticsAdapter(
            TENANT,
            WORKSPACE,
            "SigninLogs | take 5",
            start_time="2026-09-28T00:00:00Z",
            end_time="2026-09-28T01:00:00Z",
            origin="127.0.0.1",
        )


@pytest.mark.parametrize(
    "bad_origin",
    [
        "127.0.0.1",
        "127.0.0.1:8089",
        "localhost",
        "localhost:8089",
        "169.254.169.254",
        "10.0.0.5",
        "172.16.0.1",
        "192.168.1.10",
        "100.64.0.1",
        "[::1]",
        "splunk.local",
        "metadata.google.internal",
        "https://splunk.example.com",
        "user@splunk.example.com",
        "splunk.example.com/path",
    ],
)
def test_splunk_rejects_ssrf_and_non_global_origins(bad_origin):
    with pytest.raises(EvidenceError, match="unsafe_destination"):
        validate_splunk_origin(bad_origin)
    with pytest.raises(EvidenceError, match="unsafe_destination"):
        SplunkSearchAdapter(TENANT, bad_origin, search_id="job-123")


def test_splunk_dns_rebinding_blocked_before_credential_lookup(tmp_path):
    creds = _Credentials()
    call_count = {"dns": 0}

    def fake_resolver(host, port, type=None):
        del host, type
        call_count["dns"] += 1
        # Calls 1-3: __init__, preview()->request(), preview()->validate_request().
        # Call 4+: inside collect() loop before credentials.headers() -> simulates DNS rebinding to RFC1918.
        ip = "93.184.216.34" if call_count["dns"] <= 3 else "10.0.0.8"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]

    adapter = SplunkSearchAdapter(
        TENANT,
        "splunk.example.com:8089",
        search_id="job-123",
        resolve_dns=True,
        resolver=fake_resolver,
    )
    with Checkpoint(tmp_path / "splunk-rebind") as cp:
        result = collect(adapter, cp, creds, _MockTransport([{"results": []}]))
    assert result.receipt["status"] == "partial"
    assert result.receipt["reasons"] == ["unsafe_destination"]
    assert creds.calls == 0


def test_splunk_https_transport_blocks_private_dns_before_socket_connect(monkeypatch):
    def fake_socket(*args, **kwargs):
        raise AssertionError("socket should not be opened for non-global DNS target")

    monkeypatch.setattr(socket, "socket", fake_socket)
    adapter = SplunkSearchAdapter(TENANT, "splunk.example.com:8089", search_id="job-123")
    req = adapter.request()
    transport = SplunkHttpsTransport(
        adapter.origin,
        adapter.path,
        adapter.method,
        resolver=lambda host, port, type=None: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))],
    )
    with pytest.raises(EvidenceError, match="unsafe_destination"):
        transport.send(req, {"Authorization": f"Bearer {CANARY_SECRET}"}, timeout=1.0, max_bytes=4096)


@pytest.mark.parametrize(
    "bad_spl",
    [
        "search index=main | delete",
        "search index=main | outputlookup evil.csv",
        "search index=main | outputtext",
        "search index=main | collect index=other",
        "search index=main | summaryindex index=other",
        "search index=main | sendemail to=a@b.com",
        "search index=main | script python evil",
        "search index=main | runshellscript evil.sh",
        "search index=main | dump basefilename=out",
        "| rest /services/data method=POST",
    ],
)
def test_splunk_rejects_mutating_spl(bad_spl):
    with pytest.raises(EvidenceError, match="read_only_violation"):
        SplunkSearchAdapter(TENANT, "splunk.example.com:8089", search=bad_spl)


def test_splunk_collects_paginated_job_results_without_leaking_credentials(tmp_path):
    adapter = SplunkSearchAdapter(
        TENANT,
        "splunk.example.com:8089",
        search_id="sid-2026-01",
        earliest_time="2026-09-28T00:00:00Z",
        latest_time="2026-09-28T06:00:00Z",
        count=1,
        max_results=2,
    )
    pages = [
        {
            "init_offset": 0,
            "results": [{"_time": "2026-09-28T01:00:00Z", "user": "svc@contoso.com", "_cd": "evt-1"}],
        },
        {
            "init_offset": 1,
            "results": [{"_time": "2026-09-28T02:00:00Z", "user": "svc@contoso.com", "_cd": "evt-2"}],
        },
    ]
    with Checkpoint(tmp_path / "splunk-ok") as cp:
        result = collect(adapter, cp, _Credentials(), _MockTransport(pages), now=lambda: "2026-09-28T06:05:00Z")
    assert len(result.records) == 2
    assert result.receipt["status"] == "partial"
    assert result.receipt["reasons"] == ["record_limit"]
    assert CANARY_SECRET not in json.dumps(result.records) + json.dumps(result.receipt)


def test_wiz_mcp_fails_closed_when_unconfigured_and_rejects_raw_secrets(tmp_path):
    unconfigured = WizMcpAdapter(mcp_config_path=tmp_path / "missing-mcp.json")
    status = unconfigured.status()
    assert status["status"] == "optional_unconfigured"
    assert status["read_only"] is True
    with pytest.raises(EvidenceError, match="optional_unconfigured"):
        unconfigured.call_tool("wiz_list_issues", {}, tenant=TENANT, scope=["cloud"])

    bad_cfg = tmp_path / "bad-mcp.json"
    bad_cfg.write_text(
        json.dumps(
            {
                "$schema": "https://agent-plugins.org/schemas/1.0.0/mcp.schema.json",
                "mcpServers": {
                    "wiz-mcp": {
                        "type": "streamable-http",
                        "url": "https://api.wiz.io.example/mcp",
                        "headers": {"Authorization": "Bearer raw-hardcoded-token-123"},
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    rejected = WizMcpAdapter(mcp_config_path=bad_cfg)
    assert rejected.status()["status"] == "unavailable"
    assert rejected.status()["error_code"] == "raw_secret_forbidden"


@pytest.mark.parametrize(
    "disallowed_tool",
    [
        "wiz_create_issue",
        "wiz_delete_rule",
        "wiz_update_control",
        "wiz_remediate_finding",
        "execute_shell",
        "unknown_tool",
    ],
)
def test_wiz_mcp_rejects_non_allowlisted_or_mutating_tools(disallowed_tool):
    assert disallowed_tool not in READ_ONLY_TOOLS
    with pytest.raises(EvidenceError, match="tool_not_allowed"):
        validate_read_only_tool(disallowed_tool)


def test_wiz_mcp_loopback_http_server_normalizes_and_quarantines(tmp_path):
    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(length).decode("utf-8"))
            assert req["method"] == "tools/call"
            assert req["params"]["name"] == "wiz_list_issues"
            resp = {
                "jsonrpc": "2.0",
                "id": req["id"],
                "result": {
                    "structuredContent": {
                        "items": [
                            {
                                "id": "issue-1",
                                "tenantId": TENANT,
                                "updatedAt": "2026-09-28T03:00:00Z",
                                "severity": "HIGH",
                            },
                            {
                                "id": "issue-cross-tenant",
                                "tenantId": "00000000-0000-0000-0000-000000000099",
                                "updatedAt": "2026-09-28T03:00:00Z",
                            },
                            {"missing_id": True},
                        ]
                    }
                },
            }
            body = json.dumps(resp).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            del format, args

    server = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        cfg_file = tmp_path / "mcp.json"
        cfg_file.write_text(
            json.dumps(
                {
                    "$schema": "https://agent-plugins.org/schemas/1.0.0/mcp.schema.json",
                    "mcpServers": {
                        "wiz-mcp": {
                            "type": "streamable-http",
                            "url": f"http://127.0.0.1:{port}/mcp",
                            "headers": {"Authorization": "Bearer ${WIZ_MCP_TEST_TOKEN}"},
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        adapter = WizMcpAdapter(
            mcp_config_path=cfg_file,
            env_source={"WIZ_MCP_TEST_TOKEN": CANARY_SECRET},
        )
        assert adapter.status()["status"] == "configured"
        normalized = adapter.call_tool(
            "wiz_list_issues",
            {"principal": "svc@contoso.com"},
            tenant=TENANT,
            scope=["cloud-prod"],
        )
        assert normalized["reconciliation"] == {"raw": 3, "accepted": 1, "quarantined": 2, "rejected": 0}
        assert len(normalized["envelopes"]) == 1
        validate_envelope(normalized["envelopes"][0])
        assert CANARY_SECRET not in json.dumps(normalized)
    finally:
        server.shutdown()
        server.server_close()


def test_wiz_mcp_rejects_oversized_and_deep_json_and_supports_mock_stdio(tmp_path):
    # 1. Mock stdio MCP server
    server_script = tmp_path / "mock_wiz_mcp.py"
    server_script.write_text(
        "import json, sys\n"
        "req = json.loads(sys.stdin.readline())\n"
        "tool = req['params']['name']\n"
        "if tool == 'wiz_search_graph':\n"
        "    out = {'jsonrpc': '2.0', 'id': req['id'], 'result': {'structuredContent': {'nodes': [{'id': 'node-1', 'type': 'USER', 'observed_at': '2026-09-28T01:00:00Z'}]}}}\n"
        "else:\n"
        "    deep = {}\n"
        "    cur = deep\n"
        "    for _ in range(25):\n"
        "        cur['n'] = {}\n"
        "        cur = cur['n']\n"
        "    out = {'jsonrpc': '2.0', 'id': req['id'], 'result': {'structuredContent': {'items': [{'id': 'deep-1', 'nested': deep}]}}}\n"
        "sys.stdout.write(json.dumps(out) + '\\n')\n"
        "sys.stdout.flush()\n",
        encoding="utf-8",
    )
    adapter = WizMcpAdapter(
        root=tmp_path,
        limits=Limits(depth=8, response_bytes=4096),
        explicit_config={
            "type": "stdio",
            "command": "python3",
            "args": [str(server_script)],
        },
    )
    assert adapter.status()["status"] == "configured"
    ok = adapter.call_tool("wiz_search_graph", {"identity": "node-1"}, tenant=TENANT, scope=["cloud"])
    assert ok["reconciliation"]["accepted"] == 1
    validate_envelope(ok["envelopes"][0])

    # Deep JSON exceeds depth=8 and fails closed.
    with pytest.raises(EvidenceError, match="payload_limit"):
        adapter.call_tool("wiz_list_issues", {}, tenant=TENANT, scope=["cloud"])

    # Oversized HTTP payload rejected cleanly.
    class _BigHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            body = b'{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"items":[{"id":"' + (b"a" * 5000) + b'"}]}}}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            del format, args

    big_server = http.server.HTTPServer(("127.0.0.1", 0), _BigHandler)
    threading.Thread(target=big_server.serve_forever, daemon=True).start()
    try:
        big_adapter = WizMcpAdapter(
            limits=Limits(response_bytes=1024),
            explicit_config={"type": "streamable-http", "url": f"http://127.0.0.1:{big_server.server_address[1]}/mcp"},
        )
        with pytest.raises(EvidenceError, match="response_limit"):
            big_adapter.call_tool("wiz_list_issues", {}, tenant=TENANT, scope=["cloud"])
    finally:
        big_server.shutdown()
        big_server.server_close()

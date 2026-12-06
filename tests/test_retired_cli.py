"""Public CLI retirement boundaries and retained offline evidence operations."""

import json
import subprocess
import sys

import pytest

from cops import cli
from cops.routing import cli as routing_cli


@pytest.mark.parametrize(
    "argv",
    [
        ["worker", "store", "list"],
        ["worker", "execute"],
        ["lab", "run"],
        ["active-discovery", "scan"],
        ["infrastructure-services", "scan"],
        ["remote-services", "scan"],
        ["data-services", "scan"],
        ["messaging-services", "scan"],
        ["developer-services", "scan"],
        ["legacy-services", "scan"],
        ["discovery", "scan"],
        ["discovery", "resume"],
        ["web-api", "replay"],
        ["route", "review", "--authorize"],
    ],
)
def test_retired_request_rejected_before_parser_imports_or_mutation(argv, monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(cli, "build_parser", lambda: pytest.fail("retired request constructed parser"))
    before = tuple(tmp_path.iterdir())
    assert cli.main(argv, root=tmp_path) == 2
    assert tuple(tmp_path.iterdir()) == before
    assert "retired" in capsys.readouterr().err


@pytest.mark.parametrize("argv", [["authorize"], ["route", "review", "--authorize"]])
def test_routing_authorization_rejected_before_catalog_or_prompt(argv, monkeypatch, capsys):
    monkeypatch.setattr(routing_cli, "load_specialists_registry", lambda: pytest.fail("catalog was read"))
    assert routing_cli.main(argv) == 2
    assert "retired" in capsys.readouterr().err


def test_public_help_exposes_only_retained_command_families():
    result = subprocess.run([sys.executable, "-B", "-m", "cops", "--help"], text=True, capture_output=True, check=False)
    assert result.returncode == 0, result.stderr
    assert "discovery" in result.stdout and "diagnostics" in result.stdout
    for retired in ("worker", "active-discovery", "infrastructure-services", "legacy-services"):
        assert retired not in result.stdout


def test_passive_discovery_normalize_reconcile_merge_and_inspect(tmp_path, capsys):
    source = tmp_path / "dns.json"
    source.write_text(json.dumps([{"hostname": "api.example.test", "value": "192.0.2.4"}]))
    normalized = tmp_path / "inventory.json"
    assert cli.main(["discovery", "normalize", str(source), "--type", "dns", "-o", str(normalized)]) == 0
    inventory = json.loads(normalized.read_text())
    assert inventory["assets"][0]["identifier"] == "api.example.test"
    assert inventory["assets"][0]["status"] == "quarantined"
    assert len(inventory["assets"][0]["provenance"][0]["sha256"]) == 64
    scope = tmp_path / "scope.json"
    scope.write_text(json.dumps({"domains": ["example.test"]}))
    assert cli.main(["discovery", "reconcile", str(normalized), "--scope", str(scope)]) == 0
    assert json.loads(capsys.readouterr().out)["summary"]["total_assets"] == 1
    assert cli.main(["discovery", "merge", str(normalized), str(normalized)]) == 0
    assert len(json.loads(capsys.readouterr().out)["assets"]) == 1
    assert cli.main(["discovery", "inspect", str(normalized), "--json"]) == 0
    assert len(json.loads(capsys.readouterr().out)["assets"]) == 1


def test_api_inventory_and_inspection_never_need_replay(tmp_path, capsys):
    source = tmp_path / "api.json"
    source.write_text(
        json.dumps(
            {
                "openapi": "3.0.3",
                "info": {"title": "Fixture", "version": "1"},
                "servers": [{"url": "https://example.test"}],
                "paths": {"/status": {"get": {"responses": {"200": {"description": "ok"}}}}},
            }
        )
    )
    output = tmp_path / "inventory.json"
    assert cli.main(["web-api", "inventory", "--openapi", str(source), "--output", str(output)]) == 0
    assert cli.main(["web-api", "inspect", str(output), "--json"]) == 0
    document = json.loads(capsys.readouterr().out)
    assert len(document["endpoints"]) == 1
    assert document["credentials_redacted"] is True
    assert "cops.web_api.replay" not in sys.modules
    assert "cops.discovery.live_execution" not in sys.modules


def test_invalid_passive_input_is_redacted_and_does_not_create_output(tmp_path, capsys):
    source = tmp_path / "private.json"
    source.write_text('[{"hostname":"SECRET INVALID HOST"}]')
    output = tmp_path / "result.json"
    assert cli.main(["discovery", "normalize", str(source), "--type", "dns", "-o", str(output)]) == 2
    assert not output.exists()
    error = capsys.readouterr().err
    assert json.loads(error) == {"error": "invalid_request"}
    assert "SECRET" not in error


@pytest.mark.parametrize("prefix", [["handoff"], ["engagement", "handoff"]])
def test_historical_handoff_inspection_aliases_dispatch(prefix, monkeypatch, tmp_path):
    from cops.engagement import cli as engagement_cli

    saved = tmp_path / "handoff.json"
    seen = []
    monkeypatch.setattr(engagement_cli, "command_engagement_handoff", lambda args: seen.append(args) or 0)
    assert cli.main([*prefix, "inspect", "--handoff", str(saved), "--json"]) == 0
    assert len(seen) == 1
    assert seen[0].handoff_command == "inspect"
    assert seen[0].handoff == str(saved)
    assert seen[0].json is True


@pytest.mark.parametrize("payload", ['{"hostname": {"private": "SECRET"}}', '["SECRET"]', "[" * 1100])
def test_malformed_passive_records_fail_without_output_or_disclosure(payload, tmp_path, capsys):
    source = tmp_path / "private.json"
    source.write_text(payload)
    output = tmp_path / "result.json"
    assert cli.main(["discovery", "normalize", str(source), "--type", "dns", "-o", str(output)]) == 2
    assert not output.exists()
    assert json.loads(capsys.readouterr().err) == {"error": "invalid_request"}

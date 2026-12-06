from __future__ import annotations

import json

import pytest

from cops.cli import main
from cops.expansion_cli import _merge_inventories
from cops.web_api import models
from cops.web_api.importer import import_har, import_openapi, import_postman, import_raw_http
from cops.web_api.models import ApiInventory


def test_repeated_cli_sources_preserve_provenance_and_content_identity(tmp_path, capsys):
    documents = [
        {
            "openapi": "3.0.3",
            "info": {"title": title},
            "servers": [{"url": "https://api.example.test"}],
            "paths": {path: {"get": {}}},
        }
        for title, path in (("First", "/first"), ("Second", "/second"))
    ]
    paths = []
    for index, document in enumerate(documents):
        path = tmp_path / f"private-source-{index}.json"
        path.write_text(json.dumps(document), encoding="utf-8")
        paths.append(path)

    def import_in_order(order):
        args = [
            "web-api",
            "inventory",
            *(item for index in order for item in ("--openapi", str(paths[index]))),
            "--source-id",
            "opaque-source",
            "--json",
        ]
        assert main(args) == 0
        return json.loads(capsys.readouterr().out)

    forward = import_in_order((0, 1))
    reverse = import_in_order((1, 0))

    assert forward["inventory_id"] == reverse["inventory_id"]
    assert forward["provenance"] is None
    assert len(forward["provenance_sources"]) == 2
    assert {source["source_id"] for source in forward["provenance_sources"]} == {"opaque-source"}
    assert len({source["sha256"] for source in forward["provenance_sources"]}) == 2
    assert all(source["source_type"] == "openapi_import" for source in forward["provenance_sources"])
    assert ApiInventory.from_dict(forward).to_dict() == forward
    assert str(tmp_path) not in json.dumps(forward)


def test_merged_identity_uses_source_content_ignores_timestamps_and_keeps_duplicates():
    first = import_openapi({"openapi": "3.0.3", "paths": {"/same-count-a": {"get": {}}}}, source_id="a")
    second = import_openapi({"openapi": "3.0.3", "paths": {"/same-count-b": {"get": {}}}}, source_id="b")
    anchor = import_openapi({"openapi": "3.0.3", "paths": {}}, source_id="anchor")
    first.provenance.timestamp = "2026-01-01T00:00:00Z"
    second.provenance.timestamp = "2030-01-01T00:00:00Z"

    merged = _merge_inventories([first, second], "merged")
    reordered = _merge_inventories([second, first], "merged")
    duplicate = _merge_inventories([first, first], "duplicates")

    assert merged.inventory_id == reordered.inventory_id
    assert (
        _merge_inventories([first, anchor], "one").inventory_id
        != _merge_inventories([second, anchor], "two").inventory_id
    )
    assert len(duplicate.provenance_sources) == 2
    assert duplicate.provenance_sources[0].sha256 == duplicate.provenance_sources[1].sha256


@pytest.mark.parametrize("dialect", ["openapi", "swagger"])
@pytest.mark.parametrize("delimiter", ["?", "#"])
def test_cli_import_rejects_operation_path_delimiters_without_echo(dialect, delimiter, tmp_path, capsys):
    source = tmp_path / f"{dialect}.json"
    source.write_text(
        json.dumps(
            {
                ("openapi" if dialect == "openapi" else "swagger"): ("3.0.3" if dialect == "openapi" else "2.0"),
                "paths": {f"/items{delimiter}private-cli-value": {"get": {}}},
            }
        ),
        encoding="utf-8",
    )
    args = ["web-api", "inventory", "--openapi", str(source), "--json"]
    assert main(args) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "private-cli-value" not in captured.err


@pytest.mark.parametrize(
    ("field", "unsafe_value"),
    [
        ("source_id", "/private/customer/openapi.json"),
        ("path_or_uri", r"C:\Customer\openapi.json"),
        ("path_or_uri", "https://user:private-value@example.test/openapi.json"),
        ("sha256", "f" * 63),
    ],
)
@pytest.mark.parametrize("provenance_field", ["provenance", "provenance_sources"])
def test_cli_inspect_json_validates_provenance_without_echo(field, unsafe_value, provenance_field, tmp_path, capsys):
    document = import_openapi({"openapi": "3.0.3", "paths": {}}).to_dict()
    record = dict(document["provenance"])
    record[field] = unsafe_value
    if provenance_field == "provenance":
        document["provenance"] = record
    else:
        document["provenance"] = None
        document["provenance_sources"] = [record]
    source = tmp_path / "inventory.json"
    source.write_text(json.dumps(document), encoding="utf-8")

    assert main(["web-api", "inspect", str(source), "--json"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert unsafe_value not in captured.err
    assert str(source) not in captured.err


@pytest.mark.parametrize(
    "unsafe_value",
    [
        "/private/customer/openapi.json",
        r"C:\Customer\openapi.json",
        "customer/openapi.json",
        "source=customer/openapi.json",
        "user:private-value@example.test",
        "https://user:private-value@example.test/openapi.json",
        "token=private-value",
    ],
)
def test_cli_inspect_json_validates_public_labels_without_echo(unsafe_value, tmp_path, capsys):
    document = import_openapi({"openapi": "3.0.3", "paths": {}}).to_dict()
    document["imported_sources"] = [unsafe_value]
    source = tmp_path / "inventory.json"
    source.write_text(json.dumps(document), encoding="utf-8")

    assert main(["web-api", "inspect", str(source), "--json"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert unsafe_value not in captured.err
    assert str(source) not in captured.err


@pytest.mark.parametrize(
    ("field", "unsafe_value"),
    [
        ("credential_hash", "PLAINTEXT-CREDENTIAL-MARKER"),
        ("credential_hash", "F" * 64),
        ("is_redacted", False),
        ("is_redacted", "true"),
    ],
)
def test_cli_inspect_json_validates_authentication_metadata_without_echo(field, unsafe_value, tmp_path, capsys):
    document = import_har(
        {
            "log": {
                "entries": [
                    {
                        "request": {
                            "url": "https://api.example.test/private",
                            "method": "GET",
                            "headers": [{"name": "Authorization", "value": "Bearer fixture-secret"}],
                        }
                    }
                ]
            }
        }
    ).to_dict()
    document["endpoints"][0]["auth_mechanisms"][0][field] = unsafe_value
    document["sessions"][0]["auth_mechanism"][field] = unsafe_value
    source = tmp_path / "inventory.json"
    source.write_text(json.dumps(document), encoding="utf-8")

    assert main(["web-api", "inspect", str(source), "--json"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert str(unsafe_value) not in captured.err
    assert "fixture-secret" not in captured.err
    assert str(source) not in captured.err


def test_cli_inspect_json_uses_bounded_document_reader(tmp_path, capsys, monkeypatch):
    marker = "private-inspect-secret"
    source = tmp_path / f"{marker}.json"
    source.write_bytes(b"{" + marker.encode() + (b"x" * 128))
    monkeypatch.setattr(models, "MAX_WEB_API_DOCUMENT_BYTES", 32)

    assert main(["web-api", "inspect", str(source), "--json"]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert marker not in captured.err
    assert str(source) not in captured.err


@pytest.mark.parametrize("dialect", ["openapi", "swagger"])
def test_cli_import_rejects_unresolved_authorities_without_echo(dialect, tmp_path, capsys):
    source = tmp_path / f"{dialect}.json"
    if dialect == "openapi":
        document = {
            "openapi": "3.0.3",
            "servers": [{"url": "https://:443/private-cli-value"}],
            "paths": {"/": {"get": {}}},
        }
    else:
        document = {
            "swagger": "2.0",
            "host": ":private-cli-value",
            "paths": {"/": {"get": {}}},
        }
    source.write_text(json.dumps(document), encoding="utf-8")

    args = ["web-api", "inventory", "--openapi", str(source), "--json"]
    assert main(args) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "private-cli-value" not in captured.err


@pytest.mark.parametrize("scheme", ["http", "https", "ws", "wss"])
@pytest.mark.parametrize("source", ["har", "postman", "raw"])
def test_imported_transport_scheme_survives_inventory_round_trip(source, scheme):
    url = f"{scheme}://api.example.test:8443/items"
    if source == "har":
        inventory = import_har({"log": {"entries": [{"request": {"url": url, "method": "GET"}}]}})
    elif source == "postman":
        inventory = import_postman({"item": [{"request": {"url": url, "method": "GET"}}]})
    else:
        inventory = import_raw_http(f"GET {url} HTTP/1.1\r\nHost: api.example.test:8443\r\n\r\n")
    restored = ApiInventory.from_dict(inventory.to_dict())
    assert restored.endpoints[0].scheme == scheme
    assert restored.endpoints[0].host == "api.example.test:8443"
    assert restored.endpoints[0].path == "/items"


def test_har_same_authority_different_schemes_remain_distinct_inventory_entries():
    urls = ["http://api.example.test/items", "https://api.example.test/items"]
    inventory = import_har({"log": {"entries": [{"request": {"url": url, "method": "GET"}} for url in urls]}})
    assert len({endpoint.endpoint_id for endpoint in inventory.endpoints}) == 2
    assert [endpoint.scheme for endpoint in inventory.endpoints] == ["http", "https"]

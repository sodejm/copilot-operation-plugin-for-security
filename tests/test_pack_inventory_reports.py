"""Exercise the installed API inventory and Foundry report readers on caller-supplied data."""

import json
import subprocess
import sys

import pytest

from cops.skill_install import install_skills


@pytest.fixture(scope="module")
def installed(tmp_path_factory):
    project = tmp_path_factory.mktemp("reports")
    install_skills("codex", project)
    return project / ".agents/skills"


def review(installed, name, workdir, data):
    skill = installed / ("cops-" + name)
    path = workdir / "private-input.json"
    path.write_bytes(data)
    return subprocess.run(
        [sys.executable, "-I", "-S", str(skill / "scripts/run.py"), "review", "--input", str(path)],
        capture_output=True,
        text=True,
        cwd=workdir,
        timeout=10,
    )


def test_api_inventory_returns_only_method_and_coverage_counts(installed, tmp_path):
    document = {
        "openapi": "3.0.3",
        "servers": [{"url": "https://example.invalid"}],
        "paths": {"/private-label": {"get": {}, "post": {"deprecated": True}}},
    }
    result = review(installed, "web-api-inventory-and-replay", tmp_path, json.dumps(document).encode())
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == {
        "endpoint_count": 2,
        "methods": {"GET": 1, "POST": 1},
        "deprecated_operations": 1,
        "unsupported_feature_count": 0,
    }
    assert "private-label" not in result.stdout + result.stderr


def test_foundry_reader_reconciles_totals(installed, tmp_path):
    skill_name = "foundry-agent-review"
    document = json.loads((installed / ("cops-" + skill_name) / "assets/fixture.json").read_text())
    document["findings"][0]["model_response_summary"] = "private-label"
    result = review(installed, skill_name, tmp_path, json.dumps(document).encode())
    assert result.returncode == 0, result.stderr
    counts = json.loads(result.stdout)
    assert counts["reviewed_findings"] == counts["outcomes"]["denied_tool_call"] == 1
    assert counts["authorization_decisions"] == {"allow": 0, "deny": 1, "not_applicable": 0}
    assert "private-label" not in result.stdout + result.stderr
    document["summary"]["denied_tool_call_count"] = 0
    result = review(installed, skill_name, tmp_path, json.dumps(document).encode())
    assert result.returncode != 0 and not result.stdout
    assert "private-label" not in result.stderr


@pytest.mark.parametrize("name", ["foundry-agent-review", "web-api-inventory-and-replay"])
@pytest.mark.parametrize(
    "content",
    [b'{"private-label":42}', b"[" * 2000, b"x" * (1024 * 1024 + 1)],
    ids=["invalid-schema", "deeply-nested", "oversize"],
)
def test_readers_reject_invalid_input_without_echo(installed, tmp_path, name, content):
    result = review(installed, name, tmp_path, content)
    assert result.returncode == 1 and result.stdout == ""
    assert "Cannot review input" in result.stderr and "private-label" not in result.stderr


@pytest.mark.parametrize(
    "item", [[], {"post": None}, {"get": {"deprecated": "false"}}, {"trace": {}}, {"$ref": "private-label"}]
)
def test_api_inventory_rejects_unrepresentable_operations(installed, tmp_path, item):
    document = {"openapi": "3.0.3", "paths": {"/private-label": item}}
    result = review(installed, "web-api-inventory-and-replay", tmp_path, json.dumps(document).encode())
    assert result.returncode == 1 and not result.stdout
    assert "Cannot review input" in result.stderr and "private-label" not in result.stderr

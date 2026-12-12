"""Exercise the COPS SBOM command and verify its dependency graph."""

import json
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BOM = "sbom.cdx.json"
GENERATOR = "tools/generate_sbom.py"


def generate(root: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(root / GENERATOR), *args], capture_output=True, text=True, check=False)


def test_committed_sbom_matches_resolved_runtime_graph(tmp_path):
    check = generate(ROOT, "--check")
    assert check.returncode == 0, check.stderr
    bom = json.loads((ROOT / BOM).read_bytes())
    lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    manifest = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    root = bom["metadata"]["component"]
    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == "1.6"
    assert (root["name"], root["version"]) == (
        manifest["project"]["name"],
        manifest["project"]["version"],
    )
    packages = {entry["name"]: entry for entry in lock["package"]}
    components = {entry["name"]: entry for entry in [root, *bom["components"]]}
    refs = {name: entry["bom-ref"] for name, entry in components.items()}
    root_extras = packages[root["name"]].get("optional-dependencies", {})
    dependencies = {entry["ref"]: set(entry["dependsOn"]) for entry in bom["dependencies"]}
    assert set(dependencies) == set(refs.values())
    for name, entry in components.items():
        locked = packages[name]
        assert entry["version"] == locked["version"]
        assert dependencies[refs[name]] >= {refs[edge["name"]] for edge in locked.get("dependencies", [])}
    extras = {
        (condition["extra"], condition["ref"])
        for prop in root.get("properties", [])
        if (condition := json.loads(prop["value"])).get("extra")
    }
    assert extras == {(extra, refs[edge["name"]]) for extra, edges in root_extras.items() for edge in edges}
    assert dependencies[refs[root["name"]]] >= {ref for _, ref in extras}

    for filename in (GENERATOR, "pyproject.toml", "uv.lock"):
        target = tmp_path / filename
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / filename, target)
    repeated = generate(tmp_path)
    assert repeated.returncode == 0, repeated.stderr
    assert (tmp_path / BOM).read_bytes() == (ROOT / BOM).read_bytes()


def test_aggregate_and_ruleset_require_sbom_job():
    workflow = ROOT / ".github" / "workflows" / "repository-contract.yml"
    contents = workflow.read_text(encoding="utf-8")
    sbom_job = contents.split("\n  sbom:\n", 1)[1].split("\n  validate:\n", 1)[0]
    validate_job = contents.split("\n  validate:\n", 1)[1]
    template = ROOT / "tools" / "push_gate" / "draft-ruleset.json"
    rules = json.loads(template.read_bytes())["rules"]
    status_rule = next(rule["parameters"] for rule in rules if rule["type"] == "required_status_checks")
    check_name = "CycloneDX SBOM freshness"
    assert sbom_job.startswith(f"    name: {check_name}\n")
    assert {"context": check_name, "integration_id": 15368} in status_rule["required_status_checks"]
    assert "needs: [offline-pack, portability-smoke, sbom]" in validate_job
    assert 'test "$SBOM_RESULT" = success' in validate_job
    assert "uv lock --check --offline" in sbom_job
    assert "python tools/generate_sbom.py --check" in sbom_job


@pytest.mark.parametrize("change", ["deleted", "edited", "changed-input"])
def test_freshness_check_rejects_missing_or_stale_sbom(tmp_path, change):
    for filename in (GENERATOR, "pyproject.toml", "uv.lock", BOM):
        target = tmp_path / filename
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / filename, target)
    if change == "deleted":
        (tmp_path / BOM).unlink()
    elif change == "edited":
        (tmp_path / BOM).write_text("{}\n", encoding="utf-8")
    else:
        lock = tmp_path / "uv.lock"
        lock.write_bytes(lock.read_bytes() + b"\n")
    check = generate(tmp_path, "--check")
    assert check.returncode == 1
    assert "sbom.cdx.json is missing or stale" in check.stderr

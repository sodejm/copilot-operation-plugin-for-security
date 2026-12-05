"""Exercise copied SOC payloads outside the checkout with all egress denied."""

import copy
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from cops.pack_soc import SPECS

ROOT = Path(__file__).resolve().parents[1]
SOURCES = {spec["source_skill"]: spec for spec in SPECS}
GUARD = """import runpy, sys
sys.dont_write_bytecode = True
def deny(event, args):
    if event.startswith(("socket.", "subprocess.", "urllib.", "http.client.")) or event in {"os.system", "os.posix_spawn"}:
        raise RuntimeError("offline boundary violated")
sys.addaudithook(deny)
launcher = sys.argv.pop(1)
sys.argv[0] = launcher
runpy.run_path(launcher, run_name="__main__")
"""


@pytest.fixture
def installed(tmp_path):
    for spec in SPECS:
        package = ROOT / "plugins" / spec["category"] / spec["plugin_id"]
        skill = tmp_path / spec["source_skill"]
        for source, relative in [
            *((package / path, path) for path in spec["assets"]),
            *((ROOT / path, target) for path, target in spec["extra_assets"].items()),
        ]:
            destination = skill / "assets" / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            if source.is_dir():
                shutil.copytree(source, destination)
            else:
                shutil.copyfile(source, destination)
        (skill / "scripts").mkdir()
        (skill / "scripts/run.py").write_text(spec["launcher"])
        (skill / "workflow.md").write_text(spec["workflow"])
    (tmp_path / "guard.py").write_text(GUARD)
    return tmp_path


def run(installed, name, *arguments):
    return subprocess.run(
        [sys.executable, "-I", str(installed / "guard.py"), str(installed / name / "scripts/run.py"), *arguments],
        cwd=installed,
        capture_output=True,
        text=True,
        timeout=10,
        env={**os.environ, "PYTHONPATH": "", "PYTHONDONTWRITEBYTECODE": "1"},
    )


def successful(result):
    assert result.returncode == 0, result.stderr
    assert not result.stderr
    return json.loads(result.stdout)


def write_input(installed, value, name="local.json"):
    path = installed / name
    path.write_text(json.dumps(value))
    return str(path)


def case(installed):
    return json.loads((installed / "soc-investigation-planning/assets/examples/case.json").read_text())


def inventory(installed):
    return json.loads((installed / "ad-inventory-and-paths/assets/fixtures/inventory.json").read_text())


def plan():
    value = {
        "schema": "cops.ir-plan/v1",
        "action": "isolate-host",
        "tenant": "tenant-alias",
        "target": "host-alias",
        "parameters": {},
        "expected_state": "active",
        "desired_state": "isolated",
        "expires_at": "2099-01-01T00:00:00Z",
        "nonce": "nonce-alias",
        "approver_assertion": "approver-alias",
    }
    value["plan_hash"] = hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    ).hexdigest()
    return value


def claims():
    claim = {
        "source": "misp",
        "assertion": "malicious",
        "observed_at": None,
        "retrieved_at": "2026-01-01T00:00:00Z",
        "sharing_restrictions": ["unknown"],
        "confidence": None,
        "expires_at": None,
        "provenance": "private-provenance-must-not-appear",
    }
    return {
        "schema": "cops.ti-claim-review/v1",
        "indicator_digest": "a" * 64,
        "partial": True,
        "claims": [
            claim,
            {
                **claim,
                "source": "taxii",
                "assertion": "context",
                "confidence": 72,
                "expires_at": "2026-01-02T00:00:00Z",
            },
        ],
    }


@pytest.mark.parametrize("name", SOURCES)
def test_every_copied_payload_help_demo_offline_and_unchanged(installed, name):
    before = {p.relative_to(installed): p.read_bytes() for p in installed.rglob("*") if p.is_file()}
    help_result = run(installed, name, "--help")
    assert help_result.returncode == 0
    assert "Offline saved-evidence review" in help_result.stdout
    assert successful(run(installed, name, "demo"))
    after = {p.relative_to(installed): p.read_bytes() for p in installed.rglob("*") if p.is_file()}
    assert before == after


def test_soc_real_input_and_shared_evaluator(installed):
    path = write_input(installed, case(installed))
    assert successful(run(installed, "soc-investigation-planning", "validate", path))["status"] == "valid"
    next_steps = successful(run(installed, "soc-investigation-planning", "next", path))
    report = successful(run(installed, "soc-investigation-review", "report", path))
    assert report["next"] == next_steps
    assert "not independent evaluators" in SOURCES["soc-investigation-review"]["workflow"]


def test_inventory_real_input_has_counts_and_rejects_path_queries(installed):
    value = inventory(installed)
    result = successful(run(installed, "ad-inventory-and-paths", "review", write_input(installed, value)))
    assert result["mode"] == "inventory_provenance_review"
    assert result["node_counts"] and result["coverage"]
    assert all(
        status in {"complete", "partial", "unknown"} for statuses in result["coverage"].values() for status in statuses
    )
    assert "paths" not in result
    value["queries"] = [{"start": "do-not-search", "target": "do-not-select"}]
    rejected(run(installed, "ad-inventory-and-paths", "review", write_input(installed, value)))


def rejected(result):
    assert result.returncode == 2
    assert result.stdout == ""
    assert json.loads(result.stderr) == {"error": "invalid_local_evidence"}


def test_response_only_checks_saved_plan_and_current_expiry(installed):
    value = plan()
    result = successful(run(installed, "incident-response-sandbox", "review", write_input(installed, value)))
    assert result["integrity"] == "matches_content_hash"
    assert result["approval_provenance"] == "unverified_operator_assertion"
    assert "host-alias" not in json.dumps(result)
    value["target"] = "changed-alias"
    rejected(run(installed, "incident-response-sandbox", "review", write_input(installed, value)))
    value = plan()
    value["expires_at"] = "2000-01-01T00:00:00Z"
    del value["plan_hash"]
    value["plan_hash"] = hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    rejected(run(installed, "incident-response-sandbox", "review", write_input(installed, value)))


def test_saved_claims_conflicts_expiry_unknowns_and_redaction(installed):
    result = successful(
        run(
            installed,
            "threat-intelligence-enrichment",
            "review",
            write_input(installed, claims()),
            "--as-of",
            "2026-01-03T00:00:00Z",
        )
    )
    assert result["partial"] and result["conflicting_assertions"]
    assert result["claims"][0]["expiry"] == "unknown"
    assert "sharing_permissions_unknown" in result["claims"][0]["flags"]
    assert result["claims"][1]["expiry"] == "expired"
    assert "private-provenance" not in json.dumps(result)
    assets = installed / "threat-intelligence-enrichment/assets"
    assert {p.name for p in assets.iterdir()} == {"schemas", "soc_pack_review.py"}
    value = claims()
    value["claims"] = []
    empty = successful(run(installed, "threat-intelligence-enrichment", "review", write_input(installed, value)))
    assert not empty["conflicting_assertions"]
    assert any("cannot establish benignness" in item for item in empty["limitations"])


@pytest.mark.parametrize(
    "field,value",
    [
        ("source", "invented"),
        ("assertion", "benign"),
        ("retrieved_at", None),
        ("observed_at", "yesterday"),
        ("confidence", True),
        ("confidence", 101),
        ("sharing_restrictions", []),
        ("sharing_restrictions", ["unknown", "unknown"]),
        ("sharing_restrictions", ["unrecognized"]),
        ("provenance", "x" * 129),
    ],
)
def test_invalid_claims_fail_closed(installed, field, value):
    document = claims()
    document["claims"][0][field] = value
    rejected(run(installed, "threat-intelligence-enrichment", "review", write_input(installed, document)))


@pytest.mark.parametrize(
    "content",
    ['{"duplicate":1,"duplicate":2}', '{"value":NaN}', '{"value":Infinity}', "[", '"' + "x" * 1_048_576 + '"'],
    ids=["duplicate", "nan", "infinity", "truncated", "oversized"],
)
def test_bounded_json_rejects_ambiguous_and_malformed_evidence(installed, content):
    path = installed / "private-input-name.json"
    path.write_text(content)
    rejected(run(installed, "incident-response-sandbox", "review", str(path)))


def test_nonregular_and_missing_inputs_fail_without_echo(installed):
    real = Path(write_input(installed, plan()))
    symlink = installed / "private-symlink.json"
    symlink.symlink_to(real)
    for path in (symlink, installed, installed / "private-missing-name.json"):
        rejected(run(installed, "incident-response-sandbox", "review", str(path)))
    if hasattr(os, "mkfifo"):
        fifo = installed / "private-fifo.json"
        os.mkfifo(fifo)
        rejected(run(installed, "incident-response-sandbox", "review", str(fifo)))


def test_no_action_or_path_evaluators_called(installed):
    # The AD contract module is reused but its path evaluator must never be called.
    path = installed / "ad-inventory-and-paths/assets/adwb/inventory.py"
    path.write_text(
        path.read_text() + "\ndef analyze(*args, **kwargs):\n    raise RuntimeError('excluded evaluator called')\n"
    )
    assert successful(run(installed, "ad-inventory-and-paths", "review", write_input(installed, inventory(installed))))
    assets = installed / "incident-response-sandbox/assets"
    assert {p.relative_to(assets).as_posix() for p in assets.rglob("*") if p.is_file()} == {
        "soc_pack_review.py",
        "fixtures/plan.json",
    }
    for command in ("execute", "dry-run", "build-plan", "save-fixture"):
        result = run(installed, "incident-response-sandbox", command, write_input(installed, plan()))
        assert result.returncode == 2
        assert "invalid choice" in result.stderr


def test_benign_inventory_fixture_demo_equals_public_review(installed):
    path = installed / "ad-inventory-and-paths/assets/fixtures/inventory.json"
    value = json.loads(path.read_text())
    assert value["queries"] == []
    assert not any(node["protected"] for node in value["nodes"])
    assert {edge["kind"] for edge in value["edges"]} == {"member_of"}
    assert not (path.parent / "synthetic-two-forest.json").exists()
    demo = successful(run(installed, "ad-inventory-and-paths", "demo"))
    review = successful(run(installed, "ad-inventory-and-paths", "review", str(path)))
    assert demo == review
    assert review["coverage"] == {"forests": {"complete": 1}, "hosts": {"partial": 1, "unknown": 1}}


def test_static_plan_checker_matches_canonical_contract(installed):
    def load(name, path):
        spec = importlib.util.spec_from_file_location(name, path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    canonical = load(
        "canonical_ir", ROOT / "plugins/incident-response/incident-response-sandbox/incident_response/core.py"
    )
    static = load("static_ir", installed / "incident-response-sandbox/assets/soc_pack_review.py")
    base = plan()
    corpus = [base, {**base, "unexpected": True}]
    for field, value in (
        ("action", "revoke-session"),
        ("action", []),
        ("tenant", "bad alias"),
        ("target", "é"),
        ("nonce", ""),
        ("approver_assertion", "a" * 129),
        ("parameters", {"unknown": 1}),
        ("parameters", []),
        ("expected_state", "isolated"),
        ("desired_state", "active"),
        ("expires_at", "2000-01-01T00:00:00Z"),
        ("expires_at", "2099-01-01T00:00:00"),
        ("expires_at", None),
        ("expires_at", "invalid"),
        ("schema", "unknown"),
    ):
        value = {**base, field: value}
        body = {key: item for key, item in value.items() if key != "plan_hash"}
        value["plan_hash"] = hashlib.sha256(
            json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
        ).hexdigest()
        corpus.append(value)
    revoked = {**base, "action": "revoke-session", "expected_state": "valid", "desired_state": "revoked"}
    revoked["plan_hash"] = hashlib.sha256(
        json.dumps(
            {k: v for k, v in revoked.items() if k != "plan_hash"},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode()
    ).hexdigest()
    corpus.extend([revoked, {**base, "plan_hash": "tampered"}, {**base, "plan_hash": None}, None])
    for value in corpus:
        decisions = []
        for validator in (canonical.validate_plan, static.validate_saved_plan):
            try:
                validator(copy.deepcopy(value))
                decisions.append(True)
            except ValueError:
                decisions.append(False)
        assert decisions[0] == decisions[1]
    path = installed / "incident-response-sandbox/assets/fixtures/plan.json"
    assert successful(run(installed, "incident-response-sandbox", "demo")) == successful(
        run(installed, "incident-response-sandbox", "review", str(path))
    )


def test_claim_structure_checks_track_published_schema(installed):
    from jsonschema import Draft202012Validator

    schema_path = installed / "threat-intelligence-enrichment/assets/schemas/claim.schema.json"
    schema = json.loads(schema_path.read_text())
    # Timestamp rejection is exercised above; jsonschema's date-time checker
    # requires an optional dependency absent from the repository test runtime.
    validator = Draft202012Validator(schema)
    base = claims()["claims"][0]
    corpus = [base, {**base, "source": "microsoft", "confidence": 0, "provenance": None}]
    for field, value in (
        ("source", []),
        ("confidence", True),
        ("expires_at", 9),
        ("sharing_restrictions", ["unknown", "unknown"]),
        ("provenance", 7),
    ):
        corpus.append({**base, field: value})
    extra = copy.deepcopy(base)
    extra["unexpected"] = True
    corpus.append(extra)
    for claim in corpus:
        document = {**claims(), "claims": [claim]}
        result = run(installed, "threat-intelligence-enrichment", "review", write_input(installed, document))
        assert (result.returncode == 0) == validator.is_valid(claim)

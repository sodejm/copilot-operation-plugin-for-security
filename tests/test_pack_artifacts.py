"""Exercise the installed artifact commands using synthetic caller inputs."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from cops.catalog import CatalogError, find_plugin
from cops.portable import export_portable_package
from cops.routing.handoff import accept_specialist_handoff, propose_specialist_handoff

ROOT = Path(__file__).resolve().parents[1]
ARTIFACT_PACKAGE = ROOT / "plugins" / "vulnerability-management" / "artifact-security-workbench"
AS_OF = "2026-10-15T12:00:00Z"
REPORT_ARGS = (
    "--report-id",
    "report-phase1",
    "--engagement-id",
    "eng-phase1",
    "--scenario-id",
    "COPS-PHASE1",
    "--result-id",
    "res-phase1",
    "--target",
    "fixture:sample",
)


@pytest.mark.parametrize(
    "package",
    [
        "identity-access/secrets-remediation-workbench",
        "vulnerability-management/network-segmentation-workbench",
    ],
)
def test_retained_artifact_runtimes_match_canonical_sources(package):
    vendor = ROOT / "plugins" / package / "vendor"
    hashes = json.loads((vendor / "runtime-lock.json").read_text(encoding="utf-8"))["files"]
    for source in ("cops/assessments/__main__.py", "catalog/schemas/specialist-handoff.schema.json"):
        packaged = (vendor / "runtime" / source).read_bytes()
        assert packaged == (ROOT / source).read_bytes(), source
        assert hashlib.sha256(packaged).hexdigest() == hashes[source], source


@pytest.fixture(scope="module")
def installed(tmp_path_factory):
    project = tmp_path_factory.mktemp("native-artifacts")
    result = subprocess.run(
        [sys.executable, "-m", "cops", "install-skills", "--client", "codex", "--root", str(project), "--json"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    return Path(json.loads(result.stdout)["skills_root"])


@pytest.fixture(scope="module")
def exported(tmp_path_factory):
    package = tmp_path_factory.mktemp("portable-artifacts") / ARTIFACT_PACKAGE.name
    export_portable_package(ARTIFACT_PACKAGE, package)
    return package


def _run(skill, cwd, *args, stdin=None, check=True):
    return subprocess.run(
        [sys.executable, "-I", "-S", str(skill / "scripts" / "run.py"), *args],
        cwd=cwd,
        input=stdin,
        check=check,
        capture_output=True,
        text=True,
        timeout=10,
    )


@pytest.mark.parametrize(
    ("skill_name", "capability", "filename", "expected_codes", "expected_kinds"),
    [
        (
            "supply-chain-cicd-workbench",
            "supply_chain",
            "supply-chain.json",
            {"npm_registry_resolution", "npm_integrity_missing"},
            set(),
        ),
        (
            "secrets-remediation-workbench",
            "credential_history",
            "credential-history.json",
            {"credential_not_contained"},
            {"git_history"},
        ),
        (
            "tls-crypto-workbench",
            "transport_identity",
            "transport-identity.json",
            {"certificate_hostname", "mtls_not_required"},
            set(),
        ),
        (
            "cloud-posture-workbench",
            "cloud_configuration",
            "cloud-configuration.json",
            {"internet_ingress", "iam_wildcard", "workload_privilege"},
            set(),
        ),
        (
            "network-segmentation-workbench",
            "network_segmentation",
            "network-segmentation-typed.json",
            set(),
            {"dns_evidence", "firewall_policy", "flow_evidence", "kubernetes_network_policy"},
        ),
        (
            "compliance-posture-workbench",
            "compliance_evidence",
            "input.json",
            {"ineffective_control"},
            set(),
        ),
    ],
)
def test_installed_artifact_workflows(
    installed, tmp_path, skill_name, capability, filename, expected_codes, expected_kinds
):
    skill = installed / f"cops-{skill_name}"
    help_text = _run(skill, tmp_path, "--help").stdout
    assert "{demo,assess,report}" in help_text
    assert capability in _run(skill, tmp_path, "assess", "--help").stdout

    demo = json.loads(_run(skill, tmp_path, "demo").stdout)
    assert demo["schema_version"] == "cops.artifact-assessment/v1"
    assert demo["assessment_mode"] == "offline"
    assert demo["capability"] == capability
    assert demo["coverage"]["analyzed_artifact_count"] >= 1
    assert set(demo["finding_codes"].values()) == expected_codes
    assert expected_kinds <= set(demo["coverage"]["kinds"])

    caller_input = json.loads((skill / "assets" / "examples" / filename).read_text())
    caller_input["artifacts"][0]["artifact_id"] = "caller-evidence"
    path = tmp_path / "supplied input.json"
    path.write_text(json.dumps(caller_input))
    args = (capability, "--input", str(path), "--as-of", AS_OF)
    assessed = json.loads(_run(skill, tmp_path, "assess", *args).stdout)
    assert "caller-evidence" in {item["artifact_id"] for item in assessed["evidence"]}
    assert set(assessed["finding_codes"].values()) == expected_codes

    report = json.loads(_run(skill, tmp_path, "report", *args, *REPORT_ARGS).stdout)
    assert report["schema_version"] == "cops.assessment-report/v1"
    assert report["scope"]["included_targets"] == ["fixture:sample"]
    (coverage,) = report["coverage"]
    assert (coverage["mode"], coverage["provenance"], coverage["status"]) == ("import", "imported", "partial")
    assert set(coverage["evidence_records"]) == {item["sha256"] for item in assessed["evidence"]}


@pytest.mark.parametrize(
    ("skill_name", "capability", "filename"),
    [
        ("cloud-posture-workbench", "cloud_configuration", "cloud-configuration.json"),
        ("supply-chain-cicd-workbench", "supply_chain", "supply-chain.json"),
        ("tls-crypto-workbench", "transport_identity", "transport-identity.json"),
    ],
)
def test_repository_artifact_report_matches_installed_report(
    installed, exported, tmp_path, skill_name, capability, filename
):
    skill = installed / f"cops-{skill_name}"
    path = tmp_path / "supplied input.json"
    path.write_bytes((skill / "assets" / "examples" / filename).read_bytes())
    args = (capability, "--input", str(path), "--as-of", AS_OF, *REPORT_ARGS)
    expected = _run(skill, tmp_path, "report", *args).stdout
    command = [sys.executable, "-m", "cops", "report", "artifact", *args]
    result = subprocess.run(command, cwd=ROOT, check=True, capture_output=True, text=True, timeout=10)
    assert result.stdout == expected
    assert not result.stderr

    portable = subprocess.run(
        [sys.executable, "-I", "-S", str(exported / "scripts" / "report.py"), *args],
        cwd=tmp_path,
        check=True,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert portable.stdout == expected
    assert not portable.stderr

    path.write_text("{", encoding="utf-8")
    result = subprocess.run(command, cwd=ROOT, check=False, capture_output=True, text=True, timeout=10)
    assert result.returncode == 2
    assert not result.stdout
    assert json.loads(result.stderr) == {"error": "invalid_input_json"}


def test_artifact_export_runs_all_correction_cases(exported, tmp_path):
    assert {path.parent.name for path in exported.glob("skills/*/SKILL.md")} == {
        "cloud-posture-workbench",
        "supply-chain-cicd-workbench",
        "tls-crypto-workbench",
    }
    result = subprocess.run(
        [sys.executable, "-I", "-S", str(exported / "scripts" / "demo.py")],
        cwd=tmp_path,
        check=True,
        capture_output=True,
        text=True,
        timeout=10,
    )
    playback = json.loads(result.stdout)
    assert playback["mode"] == "offline"
    assert len({case["case"] for case in playback["cases"]}) == 12


@pytest.mark.parametrize(
    ("skill_id", "selector", "specialist_id"),
    [
        ("cloud-posture-workbench", "cloud_configuration", "cops-cloud-posture-specialist"),
        ("supply-chain-cicd-workbench", "supply_chain", "cops-supply-chain-specialist"),
        ("tls-crypto-workbench", "transport_identity", "cops-tls-crypto-specialist"),
    ],
)
def test_artifact_specialists_bind_consolidated_package(skill_id, selector, specialist_id):
    record = find_plugin(ARTIFACT_PACKAGE.name)
    skill = Path(record.path) / "skills" / skill_id / "SKILL.md"
    proposal = propose_specialist_handoff(
        {"engagement_id": "eng-artifact", "operator": "reviewer"},
        {"plan_id": "plan-artifact", "target": "fixture:artifact"},
        "Summarize evidence from a saved artifact",
        "planner",
        specialist_id=specialist_id,
        workflow_skill_id=skill_id,
        capability_id=specialist_id,
    )

    accepted = accept_specialist_handoff(proposal, specialist_id)
    assert accepted.status == "accepted"
    target = accepted.task["workflow_target"]
    assert target["implementation"] == skill.as_posix()
    assert target["implementation_digest"] == "sha256:" + hashlib.sha256((ROOT / skill).read_bytes()).hexdigest()
    with pytest.raises(CatalogError, match=f"{ARTIFACT_PACKAGE.name}.*{selector}"):
        find_plugin(skill_id)
    assert not (ARTIFACT_PACKAGE.parent / skill_id).exists()


def test_credential_history_never_echoes_values(installed, tmp_path):
    skill = installed / "cops-secrets-remediation-workbench"
    example = (skill / "assets" / "examples" / "credential-history.json").read_text()
    document = json.loads(example)
    record = document["artifacts"][0]["content"]["occurrences"][0]
    args = ("credential_history", "--input", "-", "--as-of", AS_OF)
    for command, extra in (("assess", ()), ("report", REPORT_ARGS)):
        safe = _run(skill, tmp_path, command, *args, *extra, stdin=example).stdout
        assert record["fingerprint"] not in safe
        assert record["author_id"] not in safe

    synthetic_value = "SYNTHETIC-DO-NOT-PRINT"
    record["secret"] = synthetic_value
    for command, extra in (("assess", ()), ("report", REPORT_ARGS)):
        result = _run(skill, tmp_path, command, *args, *extra, stdin=json.dumps(document), check=False)
        assert result.returncode == 2
        assert result.stdout == ""
        assert synthetic_value not in result.stderr
        assert json.loads(result.stderr) == {"error": "credential_value_forbidden"}

    for name in ("acquisition.py", "git_history.py", "scan_git_history.py"):
        assert not list(skill.rglob(name))


def test_legacy_network_input_and_optional_crypto(installed, tmp_path):
    network = installed / "cops-network-segmentation-workbench"
    legacy = network / "assets" / "examples" / "network-segmentation.json"
    result = _run(network, tmp_path, "assess", "network_segmentation", "--input", str(legacy), "--as-of", AS_OF)
    assert "segmentation_mismatch" in json.loads(result.stdout)["finding_codes"].values()

    crypto = installed / "cops-tls-crypto-workbench"
    sample = {"artifacts": [{"artifact_id": "public-certificate", "kind": "certificate_chain", "content": {}}]}
    result = _run(
        crypto, tmp_path, "assess", "transport_identity", "--input", "-", "--as-of", AS_OF, stdin=json.dumps(sample)
    )
    (verification,) = json.loads(result.stdout)["verification_results"]
    assert (verification["status"], verification["code"]) == ("unknown", "prerequisite_unavailable")

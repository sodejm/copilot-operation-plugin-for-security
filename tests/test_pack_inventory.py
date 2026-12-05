"""Contract tests for the declarative offline inventory."""

import json
import shutil
import subprocess
import sys
from pathlib import Path

from cops.pack_inventory import EXCLUSIONS, EXPLOIT_SOURCE_SKILL, OFFENSIVE_SOURCE_SKILLS, SPECS

ASSET_ROOT = Path("cops/pack_assets/inventory")
OUR_READERS = {
    "network-passive-discovery": "passive_observations",
    "ai-provider-assessment": "provider_outcomes",
    "host-linux-privilege-boundaries": "linux_controls",
    "host-windows-privilege-boundaries": "windows_controls",
    "kubernetes-assessment-context": "kubernetes_context",
}


def _run(reader, *args):
    return subprocess.run(
        [sys.executable, str(ASSET_ROOT / f"{reader}.py"), *args],
        check=False,
        capture_output=True,
        text=True,
    )


def _installed_reader(tmp_path, reader):
    assets = tmp_path / "assets"
    assets.mkdir(parents=True)
    for source, target in (
        (f"{reader}.py", "reader.py"),
        ("safe_reader.py", "safe_reader.py"),
        (f"{reader}.json", "fixture.json"),
    ):
        shutil.copyfile(ASSET_ROOT / source, assets / target)
    return assets / "reader.py"


def test_all_requested_source_skills_are_accounted_for_once():
    included = [spec["source_skill"] for spec in SPECS]
    assert len(OFFENSIVE_SOURCE_SKILLS) == 21
    assert set(included).isdisjoint(EXCLUSIONS)
    assert set(included) | (set(EXCLUSIONS) - {EXPLOIT_SOURCE_SKILL}) == set(OFFENSIVE_SOURCE_SKILLS)
    assert EXPLOIT_SOURCE_SKILL in EXCLUSIONS


def test_selected_specs_are_local_evidence_entrypoints_with_bundled_assets():
    for spec in SPECS:
        assert isinstance(spec, dict)
        assert spec["category"] == "offensive-security"
        assert spec["assets"] == ()
        assert spec["extra_assets"]
        assert "import socket" not in spec["launcher"]
        assert "import subprocess" not in spec["launcher"]
        assert "replay requests" in spec["workflow"]
        assert "reader.py" in spec["launcher"]
        assert "fixture.json" in spec["extra_assets"].values()


def test_our_readers_offer_help_demo_and_review_of_their_bundled_fixture(tmp_path):
    for source_skill, reader in OUR_READERS.items():
        fixture = _installed_reader(tmp_path / reader, reader).with_name("fixture.json")
        installed = fixture.with_name("reader.py")
        for args in (("--help",), ("demo",), ("review", "--input", str(fixture))):
            result = subprocess.run(
                [sys.executable, str(installed), *args], check=False, capture_output=True, text=True
            )
            assert result.returncode == 0, result.stderr
        summary = json.loads(
            subprocess.check_output([sys.executable, str(installed), "review", "--input", str(fixture)], text=True)
        )
        assert summary["network_used"] is False
        assert summary["source_skill"] == source_skill


def test_readers_accept_corresponding_saved_source_shapes_without_reporting_strings():
    source_fixture = {
        "network-passive-discovery": "plugins/offensive-security/attack-surface-planner/fixtures/synthetic/dns_ct.json",
        "host-linux-privilege-boundaries": "plugins/offensive-security/host-assessment-workbench/fixtures/synthetic/host_linux_positive_v1.json",
        "host-windows-privilege-boundaries": "plugins/offensive-security/host-assessment-workbench/fixtures/synthetic/host_windows_protected_v1.json",
        "kubernetes-assessment-context": "plugins/offensive-security/kubernetes-assessment-workbench/fixtures/synthetic/context.json",
    }
    for source_skill, path in source_fixture.items():
        result = _run(OUR_READERS[source_skill], "review", "--input", path)
        assert result.returncode == 0, result.stderr
        assert "synthetic_" not in result.stdout
        assert "payments" not in result.stdout


def test_provider_reader_reports_canonical_saved_results_from_its_bundled_fixture():
    result = _run("provider_outcomes", "review", "--input", str(ASSET_ROOT / "provider_outcomes.json"))
    assert result.returncode == 0, result.stderr
    summary = json.loads(result.stdout)["summary"]
    assert summary == {
        "saved_result_count": 2,
        "decision_counts": {"approved": 1, "denied": 1, "budget_denied": 0},
        "outcome_counts": {"completed": 1, "tool_proposal": 0, "no_effect": 1},
        "expectations_met_count": 2,
    }


def test_provider_reader_rejects_noncanonical_report_shape_without_echoing_content(tmp_path):
    report = json.loads((ASSET_ROOT / "provider_outcomes.json").read_text(encoding="utf-8"))
    report["results"][0]["unexpected_untrusted_field"] = "do-not-echo"
    malformed = tmp_path / "malformed-provider-report.json"
    malformed.write_text(json.dumps(report), encoding="utf-8")
    result = _run("provider_outcomes", "review", "--input", str(malformed))
    assert result.returncode != 0
    assert "unexpected_untrusted_field" not in result.stderr
    assert "do-not-echo" not in result.stderr


def test_readers_reject_malformed_or_oversize_input_without_echoing_keys(tmp_path):
    for reader in OUR_READERS.values():
        evidence = tmp_path / "invalid.json"
        evidence.write_text('{"untrusted_secret":"' + ("a" * 262_145) + '"}', encoding="utf-8")
        result = _run(reader, "review", "--input", str(evidence))
        assert result.returncode != 0
        assert "untrusted_secret" not in result.stderr
        assert "untrusted_secret" not in result.stdout

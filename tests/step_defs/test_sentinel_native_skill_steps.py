"""Exercise the copied Sentinel workflow payload without repository imports."""

import json
import os
import subprocess
import sys
from pathlib import Path

from pytest_bdd import given, scenarios, then, when

from cops.catalog import ROOT
from cops.sentinel_skill_pack import SENTINEL_FACETS
from cops.skill_install import install_skills

scenarios("../../specs/features/sentinel_native_skills.feature")


@given("a native defensive skill installation", target_fixture="sentinel_pack")
def native_pack(tmp_path):
    installed = install_skills("codex", tmp_path / "project")
    away = tmp_path / "unrelated"
    away.mkdir()
    return Path(installed["skills_root"]), away


def invoke(pack, facet, *arguments):
    skills, away = pack
    return subprocess.run(
        [sys.executable, "-I", str(skills / ("cops-" + facet) / "scripts/run.py"), *arguments],
        cwd=away,
        env={"PATH": os.defpath, "HOME": str(away), "PYTHONNOUSERSITE": "1"},
        capture_output=True,
        text=True,
        timeout=40,
    )


def artifact(pack, facet, *arguments):
    result = invoke(pack, facet, *arguments)
    assert result.returncode == 0, result.stderr + result.stdout
    return json.loads(result.stdout)


@then("all six Sentinel facets contain exact canonical workflow references")
def canonical_references(sentinel_pack):
    skills, _ = sentinel_pack
    assert len(SENTINEL_FACETS) == 6
    for facet, _ in SENTINEL_FACETS:
        source = ROOT / "plugins/detection-hunting/sentinel-hunt-workbench/skills" / facet / "SKILL.md"
        skill = skills / ("cops-" + facet)
        assert (skill / "references/workflow.md").read_bytes() == source.read_bytes()
        assert (skill / "assets/LICENSE").is_file()


@then("each Sentinel facet has one discoverable skill manifest")
def one_manifest(sentinel_pack):
    skills, _ = sentinel_pack
    for facet, _ in SENTINEL_FACETS:
        skill = skills / ("cops-" + facet)
        assert list(skill.rglob("SKILL.md")) == [skill / "SKILL.md"]
        assert not any(path.is_symlink() for path in skill.rglob("*"))


@when(
    "the Sentinel planning adaptation authoring validation and test commands run offline",
    target_fixture="sentinel_artifacts",
)
def run_commands(sentinel_pack):
    catalog = artifact(sentinel_pack, "plan-sentinel-hunt", "list")
    assert [hunt["id"] for hunt in catalog] == [f"H{number:02}" for number in range(1, 13)]
    assert artifact(sentinel_pack, "plan-sentinel-hunt", "explain", "H01")["id"] == "H01"
    compatibility = artifact(sentinel_pack, "adapt-sentinel-hunt", "compatibility", "H01")
    assert compatibility["live_sentinel_execution"] == "unsupported_in_v1"
    assert compatibility["surfaces"]["sentinel_analytics"]["state"] == "supported"
    validation = artifact(sentinel_pack, "validate-sentinel-hunt", "validate", "H01")
    assert validation["status"] == "passed"
    assert validation["offline_only"] is True
    assert validation["curated_scenarios"] == 48
    evaluation = artifact(sentinel_pack, "test-sentinel-hunt", "test", "H01", "--seed", "20260916")
    assert evaluation["curated_cases"] == 48
    assert evaluation["generated_perturbations"] == 250
    assert evaluation["semantic_mutations_caught"] == evaluation["semantic_mutations"] == 12
    # Review uses the same contracts and evidence, without invoking a separate reviewer.
    assert artifact(sentinel_pack, "review-sentinel-hunt", "explain", "H01")["id"] == "H01"
    skill = sentinel_pack[0] / "cops-author-sentinel-kql"
    return artifact(
        sentinel_pack,
        "author-sentinel-kql",
        "render",
        "H01",
        "--surface",
        "sentinel_analytics",
        "--params",
        str(skill / "assets/examples/h01-parameters.json"),
    )


@then("the rendered hunt remains unexecuted and requires human review")
def unexecuted(sentinel_artifacts):
    assert sentinel_artifacts["artifact_schema"] == "huntwb.rendered-hunt/v1"
    assert sentinel_artifacts["assurance"] == "rendered_not_executed"
    assert sentinel_artifacts["human_review_required"] is True
    assert sentinel_artifacts["query"]["content"]


@then("an unsupported surface fails without emitting a rendered artifact")
def unsupported_surface(sentinel_pack):
    skill = sentinel_pack[0] / "cops-author-sentinel-kql"
    result = invoke(
        sentinel_pack,
        "author-sentinel-kql",
        "render",
        "H01",
        "--surface",
        "defender_advanced_hunting",
        "--params",
        str(skill / "assets/examples/h01-parameters.json"),
    )
    assert result.returncode != 0
    assert "cannot be rendered" in result.stderr
    assert not result.stdout.strip()


@then("each Sentinel facet documents its runnable commands and shared evaluator limits")
def honest_guidance(sentinel_pack):
    skills, _ = sentinel_pack
    for facet, _ in SENTINEL_FACETS:
        text = (skills / ("cops-" + facet) / "SKILL.md").read_text()
        assert "All six Sentinel skills share the same" in text
        assert "do not represent six independent evaluators" in text
        assert "references/workflow.md" in text
        assert "No tenant connection" in text
        assert "<skill-dir>/scripts/run.py" in text
        assert str(ROOT) not in text

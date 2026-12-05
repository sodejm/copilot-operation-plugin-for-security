"""Public installer behavior from the offline skill specification."""

import json
import re
import subprocess
import sys

from pytest_bdd import given, scenarios, then, when

from cops.catalog import ROOT
from cops.skill_install import SKILLS

scenarios("../../specs/features/skill_install.feature")


@given("an empty project for offline defensive skills", target_fixture="project")
def empty_project(tmp_path):
    return tmp_path


@given("a project containing a conflicting user skill", target_fixture="project")
def conflicting_project(tmp_path):
    target = tmp_path / ".agents/skills" / SKILLS[-1].name
    target.mkdir(parents=True)
    (target / "SKILL.md").write_text("User-owned\n")
    return tmp_path


def invoke(project):
    return subprocess.run(
        [sys.executable, "-m", "cops.skill_install", "--client", "codex", "--root", str(project), "--json"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
    )


@when("the operator installs the Codex skill pack twice", target_fixture="result")
def install_twice(project):
    first = invoke(project)
    assert first.returncode == 0, first.stderr
    second = invoke(project)
    assert second.returncode == 0, second.stderr
    return json.loads(second.stdout)


@then("every curated skill has bundled runtime assets")
def bundled_assets(project):
    for spec in SKILLS:
        skill = project / ".agents/skills" / spec.name
        assert (skill / "SKILL.md").is_file()
        assert (skill / "scripts/run.py").is_file()
        assert any(path.is_file() for path in (skill / "assets").rglob("*"))
        if not spec.launcher:
            assert (skill / "assets" / spec.demo).is_file()


@then("the second installation reports every skill unchanged")
def unchanged(result):
    assert result["installed"] == []
    assert result["unchanged"] == [spec.name for spec in SKILLS]


@when("the operator tries to install the Codex skill pack", target_fixture="attempt")
def conflicting_install(project):
    return invoke(project)


@then("installation fails before adding any skills")
def conflict_preserved(attempt, project):
    assert attempt.returncode == 1
    assert "conflicts" in attempt.stderr
    assert [p.name for p in (project / ".agents/skills").iterdir()] == [SKILLS[-1].name]
    assert (project / ".agents/skills" / SKILLS[-1].name / "SKILL.md").read_text() == "User-owned\n"


@when("the operator installs the reviewed Codex skill pack", target_fixture="installed_names")
def install_reviewed(project):
    result = invoke(project)
    assert result.returncode == 0, result.stderr
    return set(json.loads(result.stdout)["skills"])


def catalog_review():
    document = ROOT / "docs/phase1-skill-review.md"
    rows = re.findall(
        r"^\| \[`([^`]+)`\]\(([^)]+)\) \| (Included|Excluded) \| ([^|]+) \|$",
        document.read_text(),
        re.MULTILINE,
    )
    result = {}
    for name, link, decision, reason in rows:
        manifest = (document.parent / link).resolve()
        assert manifest.is_relative_to(ROOT / "plugins") and manifest.is_file()
        assert manifest.name == "SKILL.md" and manifest.parent.name == name
        assert reason.strip() and name not in result
        result[name] = decision
    return result


def original_pack():
    # The original installation table identifies the seventeen qualified names.
    guide = (ROOT / "docs/skill-installation.md").read_text()
    return set(re.findall(r"^\| `(cops-[a-z0-9-]+)` \|", guide, re.MULTILINE))


@then("every catalog skill outside the original pack has a documented disposition")
def reviewed_entire_catalog():
    original = original_pack()
    assert len(original) == 17
    canonical = {path.parent.name for path in (ROOT / "plugins").glob("*/*/skills/*/SKILL.md")}
    review = catalog_review()
    assert set(review) == canonical - {name.removeprefix("cops-") for name in original}


@then("the installed skill names match the accepted catalog entries")
def reviewed_names_installed(installed_names):
    accepted = {"cops-" + name for name, decision in catalog_review().items() if decision == "Included"}
    assert installed_names == original_pack() | accepted

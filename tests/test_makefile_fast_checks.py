"""Contract checks for the contributor-only offline Make target."""

import os
import shlex
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
pytestmark = pytest.mark.skipif(not shutil.which("make"), reason="requires Make")


def dry_run(target):
    env = os.environ.copy()
    for name in ("MAKEFLAGS", "GNUMAKEFLAGS", "MFLAGS"):
        env.pop(name, None)
    result = subprocess.run(
        ["make", "-n", target, "PYTHON=probe python"],
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=True,
    )
    return [shlex.split(line) for line in result.stdout.splitlines()]


def test_fast_is_one_allowlisted_offline_pytest_invocation():
    commands = dry_run("test-fast")
    assert len(commands) == 1
    assert commands[0][:4] == ["probe python", "-m", "pytest", "-q"]
    assert commands[0][4:] == [
        "tests/test_makefile_fast_checks.py",
        "tests/test_capability_truth.py",
        "tests/test_instruction_budget.py",
        "tests/test_agent_adapters.py",
        "tests/test_squad_configuration.py",
        "tests/test_validate_docs.py",
        "tests/test_pack_artifacts.py",
        "tests/test_pack_inventory.py",
        "tests/test_pack_inventory_reports.py",
        "tests/test_pack_logging.py",
        "tests/test_pack_soc.py",
        "tests/test_skill_install.py::SkillInstallTests::test_every_client_layout_is_repeatable",
        "tests/test_skill_install.py::SkillInstallTests::test_conflict_preflight_preserves_all_skills",
    ]
    assert all((ROOT / selector.split("::")[0]).is_file() for selector in commands[0][4:])


def test_full_check_does_not_depend_on_fast_subset():
    assert dry_run("check") == [
        ["probe python", "scripts/agent/check_prerequisites.py"],
        ["probe python", "scripts/agent/check.py"],
    ]

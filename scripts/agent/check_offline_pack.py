#!/usr/bin/env python3
"""Run the same retained offline tests in CI and the local baseline."""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
INSTALLED_RUNTIME_CASE = "test_installed_runtimes_are_self_contained"
OFFLINE_MODULES = (
    "tests/test_pack_artifacts.py",
    "tests/test_governance_evidence_package.py",
    "tests/test_pack_inventory.py",
    "tests/test_pack_inventory_reports.py",
    "tests/test_pack_logging.py",
    "tests/test_pack_soc.py",
    "tests/test_defensive_commands.py",
    "tests/test_defensive_composition.py",
    "tests/test_skill_install.py",
    "tests/test_retired_cli.py",
    "tests/test_retired_discovery.py",
    "tests/test_native_skill_qualification.py",
    "tests/test_historical_receipt.py",
    "tests/test_historical_handoff.py",
    "tests/test_stored_evidence.py",
    "tests/test_report_exports.py",
    "tests/test_offline_research.py",
    "tests/test_sbom.py",
    "tests/step_defs/test_skill_install_steps.py",
    "tests/step_defs/test_sentinel_native_skill_steps.py",
)


def pytest_commands(python: str, *, coverage: bool = False) -> tuple[list[str], list[str]]:
    other_tests = ["-k", f"not {INSTALLED_RUNTIME_CASE}"]
    installed_runtime = ["tests/test_skill_install.py", "-k", INSTALLED_RUNTIME_CASE]
    if coverage:
        # Temporary source copies duplicate code and can disappear before reporting.
        runner = [
            python,
            "-m",
            "coverage",
            "run",
            "--branch",
            "--omit=*/cops-auth-source-*/*,*/pytest-of-*/pytest-*/*",
        ]
        return (
            [*runner, "-m", "pytest", *other_tests],
            [*runner, "--append", "-m", "pytest", *installed_runtime],
        )

    pytest = [python, "-m", "pytest", "-q"]
    return (
        [*pytest, *OFFLINE_MODULES, *other_tests],
        [*pytest, *installed_runtime],
    )


def run(command: list[str]) -> int:
    print("+ " + " ".join(command), flush=True)
    return subprocess.run(command, cwd=ROOT, check=False).returncode


def main(*, coverage: bool = False) -> int:
    # Preserve the isolated install check as a separate pytest invocation.
    results = [run(command) for command in pytest_commands(sys.executable, coverage=coverage)]
    if any(results):
        return 1
    if coverage:
        return run([sys.executable, "-m", "coverage", "report"])
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--coverage", action="store_true", help="Run the full test suite with branch coverage.")
    raise SystemExit(main(coverage=parser.parse_args().coverage))

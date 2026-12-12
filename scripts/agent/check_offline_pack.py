#!/usr/bin/env python3
"""Run the same retained offline tests in CI and the local baseline."""

from __future__ import annotations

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


def pytest_commands(python: str) -> tuple[list[str], list[str]]:
    pytest = [python, "-m", "pytest", "-q"]
    return (
        [*pytest, *OFFLINE_MODULES, "-k", f"not {INSTALLED_RUNTIME_CASE}"],
        [*pytest, "tests/test_skill_install.py", "-k", INSTALLED_RUNTIME_CASE],
    )


def main() -> int:
    # Preserve the isolated install check as a separate pytest invocation.
    results = []
    for command in pytest_commands(sys.executable):
        print("+ " + " ".join(command), flush=True)
        results.append(subprocess.run(command, cwd=ROOT, check=False).returncode)
    return int(any(results))


if __name__ == "__main__":
    raise SystemExit(main())

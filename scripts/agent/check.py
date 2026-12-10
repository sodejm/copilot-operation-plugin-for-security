#!/usr/bin/env python3
"""Run retained COPS repository and offline-pack checks."""

from __future__ import annotations

import ast
import subprocess
import sys
from pathlib import Path

from check_prerequisites import check_prerequisites
from repository_files import repository_files

ROOT = Path(__file__).resolve().parents[2]


def run(command: list[str], cwd: Path = ROOT) -> bool:
    print("+ " + " ".join(command), flush=True)
    result = subprocess.run(command, cwd=cwd, check=False)
    return result.returncode == 0


def validate_python(root: Path = ROOT) -> bool:
    ok = True
    for path in repository_files(root):
        if path.suffix != ".py":
            continue
        try:
            ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        except (SyntaxError, UnicodeDecodeError) as error:
            print(f"error: {error}", file=sys.stderr)
            ok = False
    if ok:
        print("Python sources parse successfully.")
    return ok


def main() -> int:
    if not check_prerequisites(ROOT):
        return 1
    checks = [
        validate_python(),
        run([sys.executable, "scripts/agent/validate_contract.py"]),
        run([sys.executable, "scripts/agent/validate_docs.py"]),
        run([sys.executable, "scripts/agent/sync_adapters.py", "--check"]),
        run([sys.executable, "scripts/agent/validate_marketplace.py"]),
        run([sys.executable, "scripts/generate_plugin_playbooks.py", "--check"]),
        run([sys.executable, "scripts/agent/install_prerequisites.py", "--validate"]),
        run([sys.executable, "scripts/agent/export_portable.py", "--check"]),
        run([sys.executable, "scripts/agent/bundle_evidence.py", "--check"]),
        run([sys.executable, "-m", "cops", "generate", "--check"]),
        run([sys.executable, "-m", "cops", "coverage", "--check"]),
        run([sys.executable, "tools/generate_sbom.py", "--check"]),
    ]
    if (ROOT / "tests").is_dir():
        checks.append(
            run(
                [
                    sys.executable,
                    "-m",
                    "pytest",
                    "-q",
                    "tests/test_pack_artifacts.py",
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
                    "-k",
                    "not test_installed_runtimes_are_self_contained",
                ]
            )
        )
        checks.append(
            run(
                [
                    sys.executable,
                    "-m",
                    "pytest",
                    "-q",
                    "tests/test_skill_install.py",
                    "-k",
                    "test_installed_runtimes_are_self_contained",
                ]
            )
        )
    checks.append(run([sys.executable, "-m", "build", "--wheel", "--outdir", "dist"]))
    checks.append(run([sys.executable, "tools/check_offline_wheel.py", "--wheel-dir", "dist"]))
    if (ROOT / ".git").exists():
        checks.append(run(["git", "diff", "--check"]))
    if all(checks):
        print("All COPS checks passed.")
        return 0
    print("One or more COPS checks failed.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

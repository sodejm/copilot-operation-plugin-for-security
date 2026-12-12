#!/usr/bin/env python3
"""Run retained COPS repository and offline-pack checks."""

from __future__ import annotations

import argparse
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


def main(*, coverage: bool = False) -> int:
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
    if not coverage and (ROOT / "tests").is_dir():
        checks.append(run([sys.executable, "scripts/agent/check_offline_pack.py"]))
    checks.append(run([sys.executable, "-m", "build", "--wheel", "--outdir", "dist"]))
    checks.append(run([sys.executable, "tools/check_offline_wheel.py", "--wheel-dir", "dist"]))
    if (ROOT / ".git").exists():
        checks.append(run(["git", "diff", "--check"]))
    if coverage and all(checks):
        checks.append(run([sys.executable, "scripts/agent/check_offline_pack.py", "--coverage"]))
    if all(checks):
        print("All COPS checks passed.")
        return 0
    print("One or more COPS checks failed.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--coverage", action="store_true", help="Run the full test suite with branch coverage.")
    raise SystemExit(main(coverage=parser.parse_args().coverage))

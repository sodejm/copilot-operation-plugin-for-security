"""Synchronize the reviewed assessment runtime without execution adapter registrations."""

from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGES = (
    "governance-compliance/compliance-posture-workbench",
    "vulnerability-management/cloud-posture-workbench",
    "vulnerability-management/supply-chain-cicd-workbench",
    "identity-access/secrets-remediation-workbench",
    "vulnerability-management/network-segmentation-workbench",
    "vulnerability-management/tls-crypto-workbench",
)
MODULES = (
    "cops/adapters/artifacts.py",
    "cops/contracts/models.py",
    "cops/contracts/lifecycle.py",
    "cops/contracts/validation.py",
    "cops/evidence/canonical.py",
    "cops/evidence/files.py",
    "cops/evidence/validation.py",
    "cops/reporting/assessment.py",
    "cops/assessments/__init__.py",
    "cops/assessments/__main__.py",
    "cops/assessments/acquisition.py",
    "cops/assessments/artifacts.py",
    "cops/assessments/cloud_inputs.py",
    "cops/assessments/crypto_inputs.py",
    "cops/assessments/jwt.py",
    "cops/assessments/network_inputs.py",
    "cops/assessments/reporting.py",
    "cops/assessments/supply_inputs.py",
)


def main() -> int:
    for package in PACKAGES:
        destination = ROOT / "plugins" / package / "vendor" / "runtime"
        destination.mkdir(parents=True, exist_ok=True)
        for module in MODULES:
            target = destination / module
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / module, target)
        for name in ("cops", "cops/adapters", "cops/contracts", "cops/evidence", "cops/reporting"):
            (destination / name / "__init__.py").write_text('"""Portable assessment runtime."""\n')
        shutil.copytree(ROOT / "catalog/schemas", destination / "catalog/schemas", dirs_exist_ok=True)
        hashes = {
            str(p.relative_to(destination)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(destination.rglob("*"))
            if p.is_file() and "__pycache__" not in p.parts
        }
        (destination.parent / "runtime-lock.json").write_text(
            json.dumps({"schema_version": "cops.runtime-lock/v1", "files": hashes}, indent=2) + "\n"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

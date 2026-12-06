"""Retirement preserves offline discovery while withdrawing executable engine surfaces."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

from cops.capabilities import build_capability_registry, generate_capability_matrix_markdown
from cops.skill_install import SKILLS, install_skills

ROOT = Path(__file__).resolve().parents[1]


def test_specialists_offer_registered_offline_skills_only():
    specialists = json.loads((ROOT / "agents/registry.json").read_text())["specialists"]
    skills = {spec.source_skill for spec in SKILLS}
    assert len(specialists) == 27
    for specialist in specialists:
        assert specialist["interactive_authorization_required"] is False
        assert specialist["required_permissions"] == ["read_supplied_local_evidence"]
        assert set(specialist["skills"]) <= skills
        assert specialist["tools"] == ["python3 -m cops run " + skill for skill in specialist["skills"]]


def test_retained_native_payload_has_no_engine_package(tmp_path):
    result = install_skills("codex", tmp_path / "project", root=ROOT)
    assert len(result["installed"]) == 38
    installed = tmp_path / "project/.agents/skills"
    assert {p.name for p in installed.iterdir()} == {spec.name for spec in SKILLS}
    retired = {"execution", "worker", "laboratory"}
    for module in installed.rglob("*.py"):
        relative = module.relative_to(installed)
        if "cops" in relative.parts:
            package_parts = relative.parts[relative.parts.index("cops") + 1 : -1]
            assert not retired.intersection(package_parts), relative
            if "adapters" in package_parts:
                # Retained artifact format metadata cannot register executable adapters.
                assert package_parts == ("adapters",), relative
                assert module.name in {"__init__.py", "artifacts.py"}, relative
                expected = (
                    b'"""Portable assessment runtime."""\n'
                    if module.name == "__init__.py"
                    else (ROOT / "cops/adapters/artifacts.py").read_bytes()
                )
                assert module.read_bytes() == expected, relative
    assert not list(installed.rglob("scan_git_history.py"))


def test_historical_engagement_demo_is_inert_repeatable_json(tmp_path):
    package = ROOT / "plugins/offensive-security/offensive-engagement-workbench"
    command = [sys.executable, "-I", str(package / "scripts/demo.py")]
    outputs = [
        subprocess.run(command, cwd=tmp_path, check=True, capture_output=True, text=True).stdout for _ in range(2)
    ]
    assert outputs[0] == outputs[1]
    data = json.loads(outputs[0])
    assert data == {
        "status": "passed",
        "mode": "historical-inspection",
        "network_requests": 0,
        "fixture_sha256": hashlib.sha256((package / "fixtures/synthetic/engagement.json").read_bytes()).hexdigest(),
        "included_target_count": 2,
        "excluded_target_count": 2,
        "execution_supported": False,
    }


def test_capability_matrix_keeps_manifest_maturity_without_schema_changes():
    registry = build_capability_registry(ROOT)
    matrix = generate_capability_matrix_markdown(registry, ROOT)
    assert registry["summary"]["by_mode"] == {"planned": 66, "import": 23, "laboratory": 0, "live-validated": 0}
    plugins = json.loads((ROOT / "catalog/plugins.json").read_text())["plugins"]
    for plugin in plugins:
        package = json.loads((ROOT / plugin["path"] / "package.json").read_text())
        row = next(line for line in matrix.splitlines() if line.startswith("| `" + plugin["id"] + "` |"))
        assert "| " + package["maturity"] + " |" in row
        capability = next(c for c in registry["capabilities"] if c["id"] == plugin["id"])
        assert "maturity" not in capability

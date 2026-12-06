from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILL = Path("skills/web-api-inventory-and-replay/SKILL.md")
PACKAGE = ROOT / "plugins/offensive-security/web-api-assessment-workbench"


def test_skill_mirrors_share_the_offline_evidence_contract():
    published = (PACKAGE / SKILL).read_bytes()
    for adapter in (".agents", ".claude"):
        assert (ROOT / adapter / SKILL).read_bytes() == published
    content = " ".join(published.decode("utf-8").split())
    assert "OpenAPI, Postman, HAR, or raw HTTP evidence" in content
    assert "does not contact any listed server" in content
    assert "Keep raw credentials, cookies, query values and request bodies out of prompts and reports" in content


def test_package_demo_imports_and_redacts_local_evidence(tmp_path):
    result = subprocess.run(
        [sys.executable, str(PACKAGE / "scripts/demo.py")],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=True,
    )
    report = json.loads(result.stdout)
    assert report["status"] == "passed"
    assert report["mode"] == "offline-inventory"
    assert report["network_requests"] == 0
    assert report["inventory"]["credentials_redacted"] is True
    assert report["inventory"]["endpoints_count"] == 4

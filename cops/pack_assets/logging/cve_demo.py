"""Exercise unresolved report integrity without testing a vulnerability."""

import json
import runpy
import tempfile
from pathlib import Path


def main() -> None:
    assets = Path(__file__).resolve().parents[1]
    helper = runpy.run_path(str(assets / "skills/cve-reachability/scripts/reachability-report.py"))
    with tempfile.TemporaryDirectory(prefix="cops-cve-integrity-") as temporary:
        root = Path(temporary)
        evidence = root / "dependency.txt"
        evidence.write_text("synthetic-package==0.0.0\n", encoding="utf-8")
        report = helper["scaffold"](str(root), "SYNTHETIC-ADVISORY", "synthetic-package")
        report["evidence"] = [helper["fingerprint"](root, "dependency.txt", "E1", 1, 1)]
        helper["check"](report, root)
        evidence.write_text("synthetic-package==0.0.1\n", encoding="utf-8")
        rejected = False
        try:
            helper["check"](report, root)
        except ValueError:
            rejected = True
        if not rejected:
            raise RuntimeError("changed evidence was unexpectedly accepted")
    print(
        json.dumps(
            {
                "schema": "cops.cve-integrity-demo/v1",
                "conclusion": "unresolved",
                "structure_and_original_hashes_valid": True,
                "changed_evidence_rejected": rejected,
                "reachability_analyzed": False,
                "exploit_executed": False,
                "network_calls": 0,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()

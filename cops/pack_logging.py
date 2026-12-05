"""Offline logging and patch-review pack descriptors for the native installer."""


def _launcher(entry: str, demo: str) -> str:
    return f'''"""Dispatch only bundled offline Python entrypoints."""
import runpy
import sys
from pathlib import Path

assets = Path(__file__).resolve().parents[1] / "assets"
sys.path.insert(0, str(assets))
entry = {entry!r}
if len(sys.argv) > 1 and sys.argv[1] == "demo":
    sys.argv.pop(1)
    entry = {demo!r}
runpy.run_path(str(assets / entry), run_name="__main__")
'''


SPECS = (
    {
        "source_skill": "cve-reachability",
        "plugin_id": "security-logging-advisor",
        "category": "logging-telemetry",
        "description": "Prepare unresolved CVE reports and check local evidence integrity; never infer reachability.",
        "assets": ("skills/cve-reachability",),
        "module": "",
        "demo": "scripts/cve_demo.py",
        "launcher": _launcher("skills/cve-reachability/scripts/reachability-report.py", "scripts/cve_demo.py"),
        "extra_assets": {"cops/pack_assets/logging/cve_demo.py": "scripts/cve_demo.py"},
        "instructions": """
Create an unresolved report with `scripts/run.py init --repository <local-repository>
--cve <advisory-id> --component <component-name> --output <new-report.json>`.
The output must be outside the repository. Collect a fingerprint with
`scripts/run.py evidence --root <evidence-directory> --file <relative-file>
--id E1`; add the returned record and references to an analyst-authored report.
Check it using `scripts/run.py check <report.json> --evidence-root <evidence-directory>`.
These checks validate report structure and evidence bytes only. They do not
verify advisory identity, call paths, prerequisites, exploitability or impact.
The demo checks an unresolved synthetic report and rejects changed evidence.
Never reproduce an exploit to fill a report field.
""",
        "workflow": "Unresolved report scaffolding and evidence-integrity checking only; analyst reachability review remains manual.",
    },
    {
        "source_skill": "logging-recommendations",
        "plugin_id": "security-logging-advisor",
        "category": "logging-telemetry",
        "description": "Draft environment-aware logging recommendations from bounded local context; require analyst review.",
        "assets": ("skills/logging-recommendations", "skills/repository-context/scripts/collect-repository-context.py"),
        "module": "",
        "demo": "scripts/recommend.py",
        "launcher": '''"""Run the bundled offline logging recommendation drafter."""
import runpy
from pathlib import Path

runpy.run_path(str(Path(__file__).resolve().parents[1] / "assets/scripts/recommend.py"), run_name="__main__")
''',
        "extra_assets": {
            "cops/pack_assets/logging/recommend.py": "scripts/recommend.py",
            "cops/pack_assets/logging/context.json": "fixtures/logging-context.json",
        },
        "instructions": """
Run `scripts/run.py recommend --context <repository-context.json> --environment
production` (or `staging` / `development`), optionally `--output <new-report.json>`.
Input is a local repository-context collector JSON object, bounded to 1 MiB;
`languages` is an object of nonnegative file counts, `frameworks_and_libraries`
and `iac_and_cloud` are string lists. Coverage fields may be absent, in which
case coverage is unknown. The bundled example is `assets/fixtures/logging-context.json`.
The deterministic rules select general, web and cloud guidance using recognized
technology names. They do not inspect implementation files or prove that logging
is missing, compliant, affordable or correctly deployed. Unknown technology names,
source paths and secret findings are never copied into the report. Partial and
unknown context coverage remain explicit. Candidate implementation files require
analyst mapping; retention and cost estimates require local calibration. The
canonical Markdown template remains available under `assets/skills/` for the
analyst's final report. The demo runs the same drafter against synthetic context.
""",
        "workflow": "Deterministic offline recommendation drafts with explicit coverage and analyst-review requirements; no configuration changes.",
    },
    {
        "source_skill": "patch-review",
        "plugin_id": "patch-security-review",
        "category": "vulnerability-management",
        "description": "Review pinned local Git changes for bounded static security candidates without executing reviewed code.",
        "assets": ("patchreview", "scripts/review.py", "scripts/demo.py"),
        "module": "",
        "demo": "scripts/demo.py",
        "launcher": _launcher("scripts/review.py", "scripts/demo.py"),
        "instructions": """
Run `scripts/run.py review --repo <local-git-repository> --base <revision>
--head <revision>`, optionally `--output <new-report.json>`. Git is required.
Both revisions are pinned to commits before bounded static inspection. Reviewed
files, hooks, filters, external diffs and text conversions are never executed.
The evaluator recognizes a limited set of Python/JavaScript patterns; a clean
report is not proof that a change is secure. Candidates remain hypotheses.
`validate` records analyst assertions and evidence notes, not independently
verified reproduction or attestation. Do not run an exploit or use credentials.
The synthetic demo only creates temporary Git history and inspects source text.
""",
        "workflow": "Bounded static local Git review; no reviewed-code execution, exploit reproduction or live integrations.",
    },
)

"""Offline payload and command guidance for canonical Sentinel skill facets."""

from __future__ import annotations

SENTINEL_ASSETS = (
    "huntwb",
    "hunts",
    "profiles",
    "fixtures",
    "schemas",
    "examples/h01-parameters.json",
    "scripts/run_demo.py",
    "LICENSE",
)

SENTINEL_FACETS = (
    ("adapt-sentinel-hunt", "Review declared Sentinel hunt surface compatibility offline."),
    ("author-sentinel-kql", "Render typed Sentinel hunt KQL artifacts without executing queries."),
    ("plan-sentinel-hunt", "Plan defensive Sentinel hunts from local catalog and contract evidence."),
    ("review-sentinel-hunt", "Review local Sentinel hunt assumptions and evidence limits."),
    ("test-sentinel-hunt", "Test Sentinel hunt reference semantics with synthetic offline fixtures."),
    ("validate-sentinel-hunt", "Validate local Sentinel hunt contracts and fixture integrity."),
)

_FACET_GUIDANCE = {
    "adapt-sentinel-hunt": (
        "Run `compatibility H01` and `explain H01`. Record the dated profile, required tables, "
        "fields and semantic gaps. Unsupported or unverified surfaces are not renderable; "
        "do not infer cross-surface parity."
    ),
    "author-sentinel-kql": (
        "After reviewing the plan, run `render H01 --surface sentinel_analytics "
        "--params <skill-dir>/assets/examples/h01-parameters.json`. Replace the example's "
        "synthetic identifiers and times with authorized scope in a new local parameter file. "
        "Only typed parameters are accepted. Keep `rendered_not_executed` and "
        "`human_review_required` in the resulting artifact."
    ),
    "plan-sentinel-hunt": (
        "Run `list`, then `explain H01` and `compatibility H01` for a selected catalog hunt. "
        "Draft a hypothesis, exact surface/profile, telemetry prerequisites, bounded scope "
        "and stopping rules. A draft plan does not authorize query execution."
    ),
    "review-sentinel-hunt": (
        "Run `explain H01` and `compatibility H01`, then inspect existing `validate H01` "
        "and `test H01 --seed 20260916` evidence. Challenge falsification, entity joins, "
        "time bounds and privacy assumptions. This workflow supports analyst review; "
        "it does not provide independent human approval."
    ),
    "test-sentinel-hunt": (
        "Run `test H01 --seed 20260916` (or `test library --seed 20260916`). The H01 "
        "reference evaluator exercises 48 curated cases, 250 generated perturbations "
        "and 12 semantic mutations. These synthetic checks do not execute a KQL parser "
        "or engine and do not measure production precision, recall or latency."
    ),
    "validate-sentinel-hunt": (
        "Run `validate H01` (or `validate library`) to check local contracts, profiles "
        "and fixture integrity. Passing static validation does not establish service "
        "compatibility or supply missing external qualification evidence."
    ),
}


def sentinel_instructions(source_skill: str) -> str:
    """Explain the supported installed commands and shared evidence honestly."""
    guidance = _FACET_GUIDANCE[source_skill]
    return (
        "\n## Sentinel workflow commands\n\n"
        "In the examples below, append each command to "
        "`python3.14 <skill-dir>/scripts/run.py`; replace `<skill-dir>` with this installed "
        "skill's absolute directory. Canonical instructions in `references/workflow.md` "
        "use repository paths; their local runtime/data equivalents live under `assets/`. "
        "The installed workflow supports `list`, `explain`, `compatibility`, `render`, "
        "`validate`, `test`, `--help` and `demo`. Development and release packaging commands "
        "are outside this installed payload.\n\n"
        f"{guidance}\n\n"
        "All six Sentinel skills share the same hunt catalog, static validator and "
        "reference evaluator. Their `demo` runs the same offline suite; the facet names "
        "do not represent six independent evaluators. Preserve the dated profile and "
        "uncertainty in any report. No tenant connection, query submission, credential "
        "lookup or live service validation is performed.\n"
    )

"""Declarative payloads for defensively bounded, offline SOC skill facets."""

_HELPER = {"cops/pack_assets/soc/review.py": "soc_pack_review.py"}


def _launcher(facet):
    return f'''"""Offline installed skill launcher."""
import sys
from pathlib import Path

sys.dont_write_bytecode = True
assets = Path(__file__).resolve().parents[1] / "assets"
sys.path.insert(0, str(assets))
from soc_pack_review import main

raise SystemExit(main({facet!r}, assets))
'''


def _spec(source, plugin, category, facet, description, assets, workflow, extra_assets=None):
    return {
        "source_skill": source,
        "plugin_id": plugin,
        "category": category,
        "description": description,
        "assets": assets,
        "module": "",
        "demo": "scripts/run_demo.py",
        "extra_assets": {**_HELPER, **(extra_assets or {})},
        "launcher": _launcher(facet),
        "instructions": "This installed facet is an offline static review. Follow references/workflow.md for its exact input and command boundary.",
        "workflow": workflow,
    }


_SOC_ASSETS = ("investigationwb/__init__.py", "investigationwb/engine.py", "examples/case.json")
_SOC_CONTEXT = """
Use sanitized aliases and content-hashed entity keys in a saved SOC case. The
canonical case engine checks scope, evidence references, competing malicious and
benign hypotheses, step dependencies and budgets. No queries or hunts run here.
Planning and review share that engine and synthetic case; they are complementary
views of the same evidence, not independent evaluators. The ranking is a
hand-authored deterministic greedy heuristic, not a calibrated probability or an
execution approval. Keep missing/partial observations and unresolved hypotheses
visible. Input must be one regular local JSON file, at most 1 MiB; it is not changed.
"""

SPECS = (
    _spec(
        "soc-investigation-planning",
        "soc-investigation-workbench",
        "detection-hunting",
        "planning",
        "Validate a saved SOC case and rank proposed evidence steps within declared budgets; no query execution.",
        _SOC_ASSETS,
        """# Saved SOC investigation planning

Run `python3 <skill-directory>/scripts/run.py --help` or `demo` for the synthetic
case. Validate real local input with `python3 <skill-directory>/scripts/run.py
validate <case.json>`. Use `next <case.json>` to inspect proposed step IDs, ranking
components and the stop reason. Start with the complete input contract in
`assets/examples/case.json`; do not substitute raw identifiers or secrets.
"""
        + _SOC_CONTEXT,
    ),
    _spec(
        "soc-investigation-review",
        "soc-investigation-workbench",
        "detection-hunting",
        "review",
        "Review saved SOC hypothesis support, contradictory evidence and coverage gaps without running hunts.",
        _SOC_ASSETS,
        """# Saved SOC investigation review

Run `python3 <skill-directory>/scripts/run.py --help` or `demo`. Review real local
input with `python3 <skill-directory>/scripts/run.py report <case.json>`.
`assets/examples/case.json` is a complete synthetic input contract. Inspect
hypothesis evidence references, completed outcomes, coverage gaps and limitations.
The report also includes the planning engine's `next` field. It does not establish
a final malicious/benign verdict, independently verify evidence, or qualify a hunt.
"""
        + _SOC_CONTEXT,
    ),
    _spec(
        "ad-inventory-and-paths",
        "ad-assessment-workbench",
        "identity-access",
        "inventory",
        "Review saved AD inventory provenance and declared collection coverage; no path search or target selection.",
        ("adwb/__init__.py", "adwb/inventory.py"),
        """# Static AD inventory and collection review

Run `python3 <skill-directory>/scripts/run.py --help` or `demo`. For real sanitized
local input run `python3 <skill-directory>/scripts/run.py review <inventory.json>`.
Use the benign inventory export in `assets/fixtures/inventory.json`, which has
`queries: []` by construction. Both demo and review read it unchanged. Nonempty
queries are rejected; do not request path selection, traversal, attack targets or
reachability.

This facet calls the canonical inventory contract and coverage helpers, not its
path analyzer. It reports typed object/edge/support counts and forest/host coverage
status counts. Inventory aliases are omitted from the aggregate output.
Collection provenance and observed/inferred support remain source assertions.
Partial or absent collectors do not prove absence. No names, endpoints, relationship
paths or candidate targets are emitted. No directory/host collection or network
access occurs. A single regular local JSON file of at most 1 MiB is read unchanged.
""",
        {"cops/pack_assets/soc/inventory.json": "fixtures/inventory.json"},
    ),
    _spec(
        "incident-response-sandbox",
        "incident-response-sandbox",
        "incident-response",
        "response",
        "Check a saved incident plan's schema, content hash and current expiry without executing actions.",
        (),
        """# Saved incident plan static review

Run `python3 <skill-directory>/scripts/run.py --help` or `demo`. Review one saved,
sanitized `cops.ir-plan/v1` file with `python3 <skill-directory>/scripts/run.py
review <plan.json>`. The exact plan fields and hash serialization are defined in
`assets/soc_pack_review.py` (`validate_saved_plan`), with a complete saved example
in `assets/fixtures/plan.json`. The static checker is compatibility-tested against
the canonical plan validator; it is not an independent evaluator. Only this static
checker and saved fixture are installed; no operational plan builder, mutation
module or general action CLI is included. Demo reviews the saved example unchanged.

Validation checks the supported saved intent, typed aliases, empty parameters,
content hash and expiry against current UTC time. It does not authenticate the
approver assertion, verify permissions or state, detect replay, issue a receipt,
approve an action, dry run, or mutate a fixture. A valid content hash is not a
signature or authorization. Tenant/target/approver/nonce values are omitted from
output. Use sanitized aliases only. One regular local JSON file up to 1 MiB is
read unchanged; no credentials, providers or live actions are supported.
""",
        {"cops/pack_assets/soc/plan.json": "fixtures/plan.json"},
    ),
    _spec(
        "threat-intelligence-enrichment",
        "threat-intelligence-enrichment",
        "detection-hunting",
        "intelligence",
        "Review saved normalized intelligence claims, conflicting assertions, expiry and missing context offline.",
        ("schemas/claim.schema.json",),
        """# Saved threat-intelligence claim review

Run `python3 <skill-directory>/scripts/run.py --help` or `demo`. Review real local
input with `python3 <skill-directory>/scripts/run.py review <claims.json>`.
Optional `--as-of 2026-01-02T00:00:00Z` selects an explicit historical review time;
otherwise current UTC time is used. Input is one regular local JSON file up to
1 MiB with exactly these fields:

```json
{"schema":"cops.ti-claim-review/v1","indicator_digest":"<64 lowercase hex characters>","partial":true,"claims":[]}
```

Each claim must follow `assets/schemas/claim.schema.json`; at most 1,000 claims
and 100 sharing restrictions per claim are accepted. Timestamps use uppercase
`T` and `Z` or a numeric UTC offset, include seconds, and are at most 40 characters;
leap seconds are rejected. Supply normalized claims previously associated with one redacted
indicator digest, not raw responses, URLs, credentials or raw indicators. The
operator asserts that association and whether acquisition was partial; this tool
does not independently verify either. Empty claims never establish benignness.

The report preserves source/assertion and sharing restrictions, flags unknown
metadata and future observations/retrievals, compares expiry with the review time,
and marks coexistence of `malicious` and `context` assertions. This is the same
simple contradiction rule used by the canonical enrichment engine, not a
calibrated verdict or independent source reconciliation. Confidence remains
source-specific. Provenance text is validated but omitted from output. Expiry is
not a cache TTL or proof of freshness. No provider modules are loaded; there are
no lookups, raw response normalization, cache refreshes or sharing approvals.
""",
    ),
)

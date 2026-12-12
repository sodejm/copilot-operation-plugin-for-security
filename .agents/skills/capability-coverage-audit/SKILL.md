---
name: capability-coverage-audit
description: Audit capability truth-in-advertising, reconcile operational readiness modes, and detect over-claiming across plugins, specialists, and scenarios.
---

# Capability coverage and truth-in-advertising audit

Audit, reconcile, and enforce strict truthfulness regarding the operational readiness of all COPS capabilities across three domains:
- **23 Distributed Plugins** (`plugins/*/*/package.json`)
- **27 Specialist Agent Profiles** (`agents/registry.json`)
- **37 Historical Security Scenario References** (`catalog/scenarios.json`)

## Operational Readiness Modes

The compatibility schema retains four readiness labels. Current capabilities are offline `planned` or `import` entries; the engine and its laboratory gate are retired. See the [retirement decision](../../../docs/decisions/0002-lab-engine-retirement.md).

1. **`planned`**:
   - Specification, routing persona, or scoping defined.
   - No autonomous or live execution path.
   - Example: Scoping planner plugins, specialist agent advisory personas, historical scenario references without execution support.
2. **`import`**:
   - Offline static file, code AST, git diff, or export manifest ingestion only.
   - Zero live service mutation; zero external network egress.
   - Example: `security-logging-advisor`, `entra-identity-workbench`, `patch-security-review`.
3. **`laboratory`**:
   - Historical schema label; the current distribution provides no laboratory engine or readiness gate.
   - A retained fixture, supplied receipt, or old scenario record does not establish current laboratory support.
   - Report any current claim of laboratory execution as a retirement-contract discrepancy.
4. **`live-validated`**:
   - Requires evidence accepted by a registered live-evidence verifier.
   - No such verifier is currently registered, so every `live-validated` mode, true `live_evidence_verified` flag, or package `live_integration: "validated"` claim fails audit.
   - Filenames, flags, manifests, and supplied receipt labels cannot establish live validation.

## CLI Usage

### Audit All Capabilities Against Truth-in-Advertising Rules

Verify that no capability makes a live claim while no live-evidence verifier is registered, and confirm exact identifier and summary reconciliation:

```bash
python3 -m cops capabilities audit --check
```

### List Reconciled Capabilities

List catalog entries with their declared modes and truth boundaries. A successful audit checks catalog consistency; it does not prove service execution or live validation:

```bash
# List all 87 catalog entries, including historical scenario references
python3 -m cops capabilities list

# Filter by operational mode
python3 -m cops capabilities list --mode import
python3 -m cops capabilities list --mode planned

# Filter by kind (plugin, specialist, scenario)
python3 -m cops capabilities list --kind plugin
python3 -m cops capabilities list --kind specialist

# Output structured JSON
python3 -m cops capabilities list --json
```

### Render Capability Mode Matrix

Generate or export the Markdown capability matrix:

```bash
python3 -m cops capabilities matrix
python3 -m cops capabilities matrix --output docs/CAPABILITIES_MATRIX.md
```

## Python API

```python
from cops.capabilities import (
    build_capability_registry,
    audit_capabilities,
    generate_capability_matrix_markdown,
    CapabilityTruthError,
)

# Build reconciled catalog
registry = build_capability_registry()

# Audit truth-in-advertising invariants
summary = audit_capabilities(registry_data=registry)
print(f"Audited {summary['total_capabilities']} capabilities successfully.")

# Generate markdown table
md = generate_capability_matrix_markdown(registry)
```

## Truth Invariant Error Codes

- `unverified_live_claim`: A capability claimed `live-validated` mode or set `live_evidence_verified` while no live-evidence verifier is registered.
- `unverified_live_integration`: A plugin package claimed `live_integration: "validated"` while no live-evidence verifier is registered.
- `missing_truth_boundary`: A capability has empty or undefined truth boundaries.
- `catalog_descriptive_drift`: Capability identifiers, duplicate detection, summaries, or audited counts diverged from the canonical sources (expected 23 plugins, 27 specialists, 37 scenarios; 87 total).

## Readiness and Generated Assets

Run the portable repository baseline for every change:

```bash
make check
```

Use focused offline tests for the changed capability and run the catalog audit above. The former `make check-laboratory` gate is retired; do not use old gate results to advertise current execution readiness.

Generate and verify package-owned offline playbooks and walkthroughs with:

```bash
python3 scripts/generate_plugin_playbooks.py
python3 scripts/generate_plugin_playbooks.py --check
```

The portable exporter can carry approved, Git-tracked package assets from `examples/`, `playbooks/`, `walkthroughs/`, `datasets/`, `provenance/`, and `signatures/`. Generated assets document and package a workflow; they are not laboratory execution evidence or live-integration proof.

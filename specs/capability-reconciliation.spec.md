# Capability Reconciliation and Truth-in-Advertising Specification

## Purpose

Define the specification for reconciling advertised and implemented capabilities in COPS. Following the integration of 23 distributed plugins, 27 specialist agent profiles, and 37 canonical security scenarios, this contract requires:
1. **Strict Operational Readiness Modes**: Every capability carries one of four schema mode values. Current supported capabilities use `planned` or `import`:
   - `planned`: Advisory profile, local scope planning, or historical scenario metadata; no execution support.
   - `import`: Offline file, source, manifest, or exported-evidence analysis and deterministic fixture playback; no live service mutation.
   - `laboratory`: Reserved historical classification; the laboratory engine is retired and unsupported.
   - `live-validated`: Reserved classification; current claims are rejected because no live-evidence verifier is registered.
2. **Truth in Advertising**:
   - Specialist agent routing profiles are explicitly recognized as advisory/planning personas without execution support. An ActionPlan is local contract metadata, not authority to dispatch.
   - Offline plugins that parse static files or replay synthetic telemetry cannot claim live cloud or live network execution.
3. **No Unverified Live Claims**:
   - No live-evidence verifier is currently registered. The audit therefore rejects every `live-validated` mode, true `live_evidence_verified` flag, and `live_integration: "validated"` package claim.
   - Filenames, flags, manifests, and supplied receipt labels are claims rather than proof and cannot establish live validation.
4. **Zero Catalog Drift**:
   - Reconciles the exact capability identity sets, rejects duplicates, and verifies summary counts across `catalog/plugins.json`, `agents/registry.json`, `catalog/scenarios.json`, and `catalog/capabilities.json`.

---

## Capability Schema Contract

Location: `catalog/schemas/capability-registry.schema.json`
Schema Version: `cops.capabilities/v1`
Registry File: `catalog/capabilities.json`

### Required Fields for Each Capability Entry
- `id`: Unique identifier of the plugin, specialist profile, or scenario.
- `name`: Human-readable display name.
- `kind`: `plugin`, `specialist`, or `scenario`.
- `mode`: `planned`, `import`, `laboratory`, or `live-validated`.
- `domain`: Functional cybersecurity domain or family.
- `validation_status`: `validated` or `unverified`.
- `truth_boundaries`: Mandatory non-empty statement of what the capability can and cannot do.
- `evidence_requirements`: List of verifiable artifacts required for the claimed mode.
- `live_evidence_verified`: Boolean flag indicating whether live execution proof has been verified.

---

## Truth-in-Advertising Invariants

1. **Unverified Live Execution**: Until a live-evidence verifier is registered, any `mode == "live-validated"` or `live_evidence_verified == True` claim fails with `unverified_live_claim`.
2. **Unverified Live Integration in Packages**: Until a live-evidence verifier is registered, any plugin whose package manifest specifies `support.live_integration == "validated"` fails with `unverified_live_integration`.
3. **Mandatory Truth Boundaries**: Any capability with empty, whitespace-only, or missing `truth_boundaries` fails with `missing_truth_boundary`.
4. **Descriptive Drift Prevention**: Duplicate or mismatched capability identifiers, inconsistent summaries, or deviation from the canonical counts (23 plugins, 27 specialists, 37 scenarios; 87 total) fails with `catalog_descriptive_drift`.

## Offline and Historical Evidence

Offline fixtures, generated playbooks, and generated walkthroughs validate
deterministic package logic. They do not establish laboratory readiness. The
current registry assigns packages to `planned` or `import`, specialist profiles
to `planned`, and scenarios to historical `planned` metadata. No current entry
establishes supported laboratory or live execution.

The former `make check-laboratory` target and executable laboratory engine are
removed. Use the [retirement record](../docs/decisions/0002-lab-engine-retirement.md)
for historical source custody and the interface boundary.

The portable baseline remains:

```bash
make check
```

Package playbooks and walkthroughs are generated and checked with:

```bash
python3 scripts/generate_plugin_playbooks.py
python3 scripts/generate_plugin_playbooks.py --check
```

Portable exports include approved, Git-tracked package assets under `examples/`, `playbooks/`, `walkthroughs/`, `datasets/`, `provenance/`, and `signatures/`. Their presence proves packaging completeness only; it does not prove execution, isolation, restoration, or live integration.


## Offline Host Diagnostics

`cops diagnostics --package sentinel-hunt-workbench --json` inspects local
package assets and capability claims. The host matrix covers the retained offline
interfaces on Linux and macOS, plus Windows x64 (`AMD64` or `x86_64`) with Python
3.14 or newer. Windows ARM64 and 32-bit architectures remain unqualified and fail
the architecture check. This matrix makes no laboratory, service, network-tool,
or live-provider readiness claim.

Ordinary diagnostics report optional executable availability without requiring
it for package readiness. `--strict` still rejects missing optional executables
and degraded packages. An unsupported host, missing or invalid package manifest,
or failed capability audit remains a failure. JSON mode writes the complete
report to stdout and returns exit status 1 when `all_ready` is false; an empty
stderr does not imply success.

The installed-wheel matrix verifies the public command on native Linux, macOS,
and Windows runners. Platform-mocked regression tests establish diagnostic
policy only; they do not substitute for that installed-wheel verification.

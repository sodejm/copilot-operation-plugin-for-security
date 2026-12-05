# COPS Attack Path Workbench

The Attack Path Workbench converts approved, offline evidence into a reviewable graph, traces both finding-to-crown-jewel paths and **principal-rooted identity blast radius**, identifies multi-path remediation **choke points**, and derives **defensive potential indicators** for Microsoft Sentinel, Splunk, Azure, and Wiz. It is strictly a defensive analytical and hunting capability—never an offensive exploitation tool.

The current manifest demo uses the package's illustrative export contract to show the complete intake-to-report workflow. The illustrative contract is not a Wiz mapping, and live Wiz query rendering remains `blocked_pending_docs` until approved local documentation defines Wiz fields and semantics. Optional adapters for Wiz.io MCP, Microsoft Sentinel, Splunk, and Azure Graph/ARM/ARG are strictly opt-in, read-only, fail-closed when unconfigured, and `live_integration` remains `unverified`. A path or indicator in the report describes relationships and hypotheses in supplied evidence; it does not prove compromise, exploitation, attacker activity, or complete production coverage.

## Prerequisites and quick start

Run from the repository root with Python 3.11 or later:

```bash
python3 -m cops demo attack-path-workbench
```

You can also invoke defensive identity blast-radius and indicator analysis directly in plain language (no red-team Rules of Engagement gate is required for offline or read-only analysis; routes to `cops-threat-hunter`):

```bash
python3 -m cops attack-path "What is the blast radius of svc-deploy@contoso.com and what indicators should we look for in Sentinel and Splunk?"
```

When `--input` or `--azure-manifest` is omitted, `cops attack-path` makes zero network calls and emits a bounded read-only collection plan plus adapter readiness status. To analyze a local manifest directly:

```bash
scratch="$(mktemp -d "${TMPDIR:-/tmp}/cops-attack-path.XXXXXX")"
chmod 700 "$scratch"
python3 plugins/detection-hunting/attack-path-workbench/scripts/attackpath.py \
  analyze plugins/detection-hunting/attack-path-workbench/fixtures/illustrative/input.json \
  --output-dir "$scratch/report"

python3 plugins/detection-hunting/attack-path-workbench/scripts/attackpath.py \
  analyze-blast-radius --identity svc-deploy@contoso.com \
  --input plugins/detection-hunting/attack-path-workbench/fixtures/illustrative/input.json \
  --output "$scratch/blast-radius"
```

The public `cops demo` command creates an owner-only temporary workspace, verifies the
playback, and removes the workspace. Direct commands require their final output directory not to exist.
Remove any retained scratch parent after review.

See [the playbook](docs/PLAYBOOK.md) before applying the workflow to other authorized evidence, [the Azure guide](docs/azure-entitlements.md) for Azure Graph/ARM entitlement analysis, and [the verification guide](docs/VERIFICATION.md) for package checks.

## Design and data flow

1. The input manifest declares context and one or more local sources (illustrative graph, Azure Graph/ARM/ARG manifest, or normalized adapter export via `attackpath.adapters`).
2. Intake validates source type, hashes, and ingestion bounds; unusable records are quarantined instead of silently entering the graph.
3. Normalization creates typed graph nodes (`asset`, `identity`, `data`, `service`) and edges (including `delegates_to`, `member_of`, and `can_impersonate`, plus Azure `app_role_assignments` and `conditional_access`/`authentication_strengths` context) and records excluded evidence.
4. Path and blast-radius engines trace both finding-to-crown-jewel routes and principal-rooted downstream reachability (`modelled_reachable`, `conditional`, `latent`, `blocked`, `unknown`) across scopes, resources, data planes, permissions, and downstream identities, ranking multi-path `choke_points`.
5. `attackpath/indicators.py` deterministically derives defensive hunting/monitoring indicators (`attackpath.indicators/v1`) with correlation keys, benign confounders, coverage caveats, and read-only queries for Sentinel (KQL), Splunk (SPL), Azure Monitor/Activity/Entra (KQL), and Wiz (`blocked_pending_docs` intent).
6. Reporting emits graph, evidence, coverage, actions, JSON/Markdown reports, and a completion manifest containing artifact hashes.
7. Optional read-only adapters (`wiz_mcp`, `sentinel`, `splunk`, `azure`) provide offline export normalization, bounded query/collection plans, and opt-in fail-closed connector validation with zero network calls during default offline runs.

## Contracts and artifacts

| Contract or artifact | Purpose | Key fields | Producer and consumer | Definition and validation |
| --- | --- | --- | --- | --- |
| Input manifest | Selects local sources and assessment context | `schema_version`, `sources`, `context` | Evidence preparer → CLI | `schemas/input-v1.schema.json` |
| Illustrative export | Supplies synthetic canonical records | `schema_version`, `records` | Fixture → illustrative adapter | `schemas/illustrative-export-v1.schema.json`; explicitly not a vendor field mapping |
| `graph.json` | Exposes normalized nodes and edges for review | nodes, edges, evidence references | Normalizer → path analyzer and analyst | Output records contract in `schemas/records-v1.schema.json` |
| `report.json` | Holds coverage, evidence, supported/candidate paths, exclusions, and actions | `coverage`, `graph`, `quarantine`, `supported_paths`, `candidate_paths`, `attack_flow` | Analyzer → reviewer | `schemas/report-v2.schema.json` |
| `blast-radius.json` | Holds principal-rooted downstream reachability and ranked multi-path choke points | `root_identity`, `reachability`, `paths`, `choke_points`, `conditional_access_context` | Blast-radius engine → analyst and indicator generator | `schemas/blast-radius-v1.schema.json` |
| `indicators.json` | Holds defensive telemetry signals, confounders, caveats, and bounded queries | `analysis_disclaimer`, `platforms_requested`, `indicators`, `queries` | Indicator generator → defender / SIEM / planner | `schemas/indicators-v1.schema.json` |
| `completion.json` | Binds the completed report set to one run | `run_id`, `status`, `files` | Reporter → downstream verifier | `schemas/completion-v1.schema.json` |
| `wiz-query-intent.json` | Records the unrendered vendor query request and blocker | requested identifiers, `render_status` | Query helper → reviewer | Must remain `blocked_pending_docs` without approved documentation |

## Reading the report

Review coverage, quarantine, Conditional Access uncertainty, and graph exclusions before paths or blast-radius summaries. A `modelled_reachable` or supported path reflects predicates in supplied evidence and stated assumptions, not confirmed compromise. Treat `conditional`, `latent`, `unknown`, and candidate routes as hypotheses requiring the stated follow-up checks. Defensive indicators include benign confounders and coverage caveats and must never be treated as proof of adversary activity on their own.

The package contains separately versioned illustrative, Azure entitlement, blast-radius, indicator, and optional adapter contracts. Passing offline checks establishes deterministic local behavior, not live Wiz, Sentinel, Splunk, or Azure integration, exploitability, business impact, or production coverage.

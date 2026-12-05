# attack-path-workbench offline walkthrough

Analyze principal-rooted identity blast radius, conditional paths, and defensive hunting indicators from offline exports with optional read-only adapters.

This walkthrough uses only declared repository Python entrypoints. Review the
[operator playbook](../docs/PLAYBOOK.md) and the
[machine-readable playbook](../playbooks/offline-assessment.json) before running them.
The generator records commands as argv and does not execute them.

Run repository-root entrypoints from the repository root. Commands marked with the
package directory run from the exported package directory.

## 1. demo

Run the complete illustrative intake, graph, path-analysis, report, rerun, and rejection playback.

Working directory: `.`.

```text
python3 plugins/detection-hunting/attack-path-workbench/scripts/run_demo.py
```

Expected evidence:

- the declared command exits successfully.
- reported results are limited to the supplied offline fixtures and metadata.
- Expected durable writes: `[]`.

## 2. validation-1

offline package gate

Working directory: `.`.

```text
python3 plugins/detection-hunting/attack-path-workbench/scripts/validate-package.py
```

Expected evidence:

- the declared command exits successfully.
- reported results are limited to the supplied offline fixtures and metadata.
- Expected durable writes: `[]`.

## Corrected and insufficient paths

This package does not declare a separate corrected/insufficient fixture pair.
A successful demo or validation exit status is therefore structural or offline
evidence only; absence of that comparison is insufficient evidence of live
effectiveness, installation, or authorization.

## Cleanup and reset

The declared entrypoints have no durable output destination in their argv.

Inspect package changes from the repository root:

```text
git status --short -- plugins/detection-hunting/attack-path-workbench
```

Restore or delete only files created by the walkthrough. Do not reset unrelated work.

## Limits

- Offline blast-radius, Azure entitlement, and defensive indicator analyses are validated offline with zero network calls; illustrative exports use a synthetic contract.
- Optional live/MCP adapters (wiz_mcp, sentinel, splunk, azure) are read-only, opt-in, fail-closed when unconfigured, and live_integration remains unverified.
- Wiz query intents remain blocked_pending_docs without approved vendor documentation; business-impact ratings and ATT&CK flow serialization remain unrated/pending approved local reference material.
- Isolated laboratory execution is unverified unless separate run evidence says otherwise.
- These offline commands do not establish source authenticity or permission for live actions.

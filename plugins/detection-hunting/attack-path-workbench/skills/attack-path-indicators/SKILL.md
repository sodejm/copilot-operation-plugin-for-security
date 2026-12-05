---
name: attack-path-indicators
description: "Use for requests to identify potential indicators to look for in the environment, audit signals, or defensive KQL/SPL queries from an identity blast-radius or attack-path report."
---

# Defensive Environment Indicators

Derive deterministic, strictly defensive telemetry signals, benign confounders, coverage caveats, and bounded read-only query templates (`attackpath.indicators/v1`) from `attackpath.blast_radius/v1`, `attackpath.azure.report/v1`, or `attackpath.report/v2`.

## Workflow

1. Generate indicators inline during `analyze-blast-radius` (enabled by default unless `--no-indicators` is passed) or standalone from an existing report:
   - `python3 scripts/attackpath.py derive-indicators --report <report.json> --output <dir> --platforms sentinel,splunk,azure,wiz`
2. Review `indicators.json` and `indicators.md`:
   - Sentinel (`KQL`) and Splunk (`SPL`) templates are `ready_offline_template` with `| take 100` / `| head 100` bounds and sanitized literals.
   - Azure Monitor outputs read-only audit filter templates (`AzureActivity`, `AuditLogs`, `SigninLogs`, `AADServicePrincipalSignInLogs`, `StorageBlobLogs`).
   - Wiz query rendering stays `blocked_pending_docs` until official Wiz API documentation is attached; do not fabricate Wiz GraphQL queries.

## Guardrails

- Present indicators strictly as defensive review leads paired with `benign_confounders` and `coverage_caveats`, never as proof of compromise or attacker activity.
- Never execute queries against live customer environments unless an authorized connector is explicitly invoked by the operator outside this offline workbench.

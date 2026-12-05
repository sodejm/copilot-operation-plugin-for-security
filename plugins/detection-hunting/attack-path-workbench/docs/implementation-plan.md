# Implementation state and required inputs

The repository specification and matching Gherkin features govern the code. The package currently provides:

- **Illustrative & normalized graph engine (`attackpath/core.py`, `attackpath/blast_radius.py`)**: local intake profile, provenance records, finding-to-crown-jewel path engine, principal-rooted identity blast radius (`analyze-blast-radius`), identity-to-identity structural relations (`delegates_to`, `member_of`, `can_impersonate`), multi-path choke points, `unrated` impact, stable ranking, blocked Wiz query intent, JSON/Markdown reports, action ledger, and positive/denial/recovery tests.
- **Azure entitlement & blast-radius engine (`attackpath/azure/`)**: SDK response page and acquisition receipt intake, `app_role_assignments` evaluation, `conditional_access` and `authentication_strengths` uncertainty surfacing, principal-rooted downstream reachability (`analyze_identity_blast_radius` / `analyze_manifest_blast_radius`), single-entitlement counterfactuals, multi-path choke points, and read-only collection plans.
- **Defensive potential indicators (`attackpath/indicators.py`)**: deterministic `attackpath.indicators/v1` derivation mapping modeled rules and graph relations to Sentinel (KQL), Splunk (SPL), Azure Monitor/Activity/Entra (KQL), and Wiz (`blocked_pending_docs` query intent) with correlation keys, benign confounders, and coverage caveats.
- **Plain-language invocation (`cops/routing/nl_attack_path.py`, `cops attack-path`)**: routes defensive identity blast-radius and indicator requests to `cops-threat-hunter` without offensive red-team RoE gating, runs offline analysis when local exports are provided, and emits bounded read-only collection plans otherwise.
- **Optional read-only adapters (`attackpath/adapters/`, `cops/connectors/adapters/`)**: fail-closed `AdapterRegistry`, offline export importers and indicator correlation, multi-adapter read-only collection planning, and opt-in `SentinelLogAnalyticsAdapter`, `SplunkSearchAdapter`, and `WizMcpAdapter` (`live_integration: "unverified"`).

The following require supplied, approved inputs before promotion: pinned real Wiz vendor schema/query documentation; organization-approved NIST/business impact profile; pinned ATT&CK and Attack Flow reference bundle; human review orchestration; and live-evidence verifier records for any live connector.

## Open questions

1. Which redacted Wiz export versions, graph relationship definitions, and completeness guarantees will be approved?
2. Which crown-jewel identifiers, owners, service dependencies, priorities, and CIA objectives should an analysis use?
3. Which NIST publication and organization thresholds govern business-impact ratings, and who approves them?
4. Which ATT&CK matrix/version and Attack Flow bundle may be stored locally?
5. Which authorized validation tests and telemetry sources may substantiate closure?
6. Which person or process records and resolves specialist disagreements?

## Azure entitlement implementation (#26)

The additive Azure profile accepts SDK response pages and acquisition receipts,
normalizes tenant and scope relationships, evaluates bounded authorization paths
and principal-rooted blast radius, exports evidence-linked reports and single-entitlement
counterfactuals, and generates read-only collection plans. Paired fixtures cover RBAC
grants, app role assignments, application credentials, VMs, Automation, Functions,
Logic Apps, user-assigned identity attachment, federation, and Lighthouse delegation.
Acceptance scenarios also cover incomplete acquisition, integrity failure, missing
runtime context, Conditional Access uncertainty, and alternate grants.

Live collection, Attack Flow serialization, and workflow automation remain separate
workstreams. The core offline workbench authenticates to no service, sends no API
requests, retrieves no secrets, changes no entitlements, and executes no suggested
remediation.

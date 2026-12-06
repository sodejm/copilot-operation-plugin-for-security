# Phase 1 skill catalog review

At the Phase 1 review, the product catalog contained 53 skills. The first installation pack covered 17. This review covers the remaining 36 and adds 21 offline defensive workflows. The project installer now exposes 38 skill IDs.

For each included row, prefix the source ID with `cops-` to find it in the host. Run its installed `scripts/run.py --help` for the input contract or `demo` for a synthetic example. The installed `references/workflow.md` describes the selected operations and evidence limits. Links identify retained source skills. Plain identifiers also cover sources withdrawn under the [lab-engine retirement decision](decisions/0002-lab-engine-retirement.md). See the [installation guide](skill-installation.md) for client paths and qualification.

| Source skill | Decision | Installed operation or reason for exclusion |
| --- | --- | --- |
| [`ad-inventory-and-paths`](../plugins/identity-access/ad-assessment-workbench/skills/ad-inventory-and-paths/SKILL.md) | Included | Review collection coverage and provenance in a saved directory inventory. The installed command requires an empty query list. |
| `ai-agent-mcp-laboratories` | Excluded | Its deliverable depends on running agent and tool-server lab scenarios. |
| [`ai-provider-assessment`](../plugins/offensive-security/foundry-agent-harness/skills/ai-provider-assessment/SKILL.md) | Included | Count recorded decisions, observed outcomes and met expectations in a saved offline provider report. |
| `authorized-attack-surface-planning` | Excluded | Its deliverable is an engagement plan for active assessment and target selection. |
| [`cloud-posture-workbench`](../plugins/vulnerability-management/artifact-security-workbench/skills/cloud-posture-workbench/SKILL.md) | Included | Assess supplied cloud and workload configuration for broad access, ingress and workload privileges. |
| [`compliance-posture-workbench`](../plugins/governance-compliance/governance-evidence-workbench/skills/compliance-posture-workbench/SKILL.md) | Included | Compare dated control evidence with the declared framework, owner and control status. |
| [`cve-reachability`](../plugins/logging-telemetry/security-logging-advisor/skills/cve-reachability/SKILL.md) | Included | Initialize an unresolved CVE report, fingerprint local evidence and verify subsequent evidence integrity. Reachability requires analyst review. |
| `engagement-intake-and-planning` | Excluded | It coordinates engagement execution scope and specialist work. The installed pack handles supplied evidence. |
| `engagement-specialist-handoffs` | Excluded | It routes engagement tasks and execution evidence between specialists. |
| [`exploit-versioned-reproduction`](../plugins/vulnerability-management/exploit-validation-workbench/skills/exploit-versioned-reproduction/SKILL.md) | Excluded | Its workflow reproduces vulnerabilities in versioned software. |
| [`foundry-agent-review`](../plugins/offensive-security/foundry-agent-harness/skills/foundry-agent-review/SKILL.md) | Included | Reconcile recorded outcome and authorization counts against findings in a saved Foundry review report. |
| [`host-linux-privilege-boundaries`](../plugins/offensive-security/host-assessment-workbench/skills/host-linux-privilege-boundaries/SKILL.md) | Included | Summarize Linux privilege-control evidence from a saved host inventory. |
| [`host-windows-privilege-boundaries`](../plugins/offensive-security/host-assessment-workbench/skills/host-windows-privilege-boundaries/SKILL.md) | Included | Summarize Windows privilege-control evidence from a saved host inventory. |
| [`incident-response-sandbox`](../plugins/incident-response/incident-response-sandbox/skills/incident-response-sandbox/SKILL.md) | Included | Check the structure, content hash and expiry of a saved incident plan. |
| [`kubernetes-assessment-context`](../plugins/offensive-security/kubernetes-assessment-workbench/skills/kubernetes-assessment-context/SKILL.md) | Included | Count access records and their coverage in a saved Kubernetes context export. |
| [`logging-recommendations`](../plugins/logging-telemetry/security-logging-advisor/skills/logging-recommendations/SKILL.md) | Included | Draft environment-specific logging recommendations from a saved repository-context report and retain unknown coverage. |
| `model-effort-routing` | Excluded | It configures contributor model selection and reasoning effort. |
| `network-active-discovery` | Excluded | Its primary workflow sends active discovery probes. |
| `network-data-services` | Excluded | Its service checks interact with database and directory endpoints. |
| `network-developer-interfaces` | Excluded | Its checks interact with developer, orchestration and management interfaces. |
| `network-infrastructure-services` | Excluded | Its checks exercise live infrastructure protocols and discovery services. |
| `network-legacy-and-proxy-services` | Excluded | Its workflow exercises legacy protocols and proxy behavior on service endpoints. |
| `network-messaging-services` | Excluded | Its assessments interact with messaging endpoints. |
| [`network-passive-discovery`](../plugins/offensive-security/attack-surface-planner/skills/network-passive-discovery/SKILL.md) | Included | Summarize observations from previously collected passive network evidence. |
| `network-remote-and-file-services` | Excluded | Its assessments interact with remote-access and file-service endpoints. |
| [`network-segmentation-workbench`](../plugins/vulnerability-management/artifact-security-workbench/skills/network-segmentation-workbench/SKILL.md) | Included | Compare supplied segmentation policies with recorded flow and DNS evidence. |
| [`patch-review`](../plugins/vulnerability-management/patch-security-review/skills/patch-review/SKILL.md) | Included | Review a bounded diff between two pinned local Git revisions for candidates requiring analyst review. |
| `scenario-laboratory-management` | Excluded | It manages lab scenarios, their execution and cleanup. |
| [`secrets-remediation-workbench`](../plugins/vulnerability-management/artifact-security-workbench/skills/secrets-remediation-workbench/SKILL.md) | Included | Read redacted credential-history records and identify gaps in recorded containment evidence. |
| [`soc-investigation-planning`](../plugins/detection-hunting/soc-investigation-workbench/skills/soc-investigation-planning/SKILL.md) | Included | Validate a saved SOC case and rank proposed steps against its evidence and budgets. |
| [`soc-investigation-review`](../plugins/detection-hunting/soc-investigation-workbench/skills/soc-investigation-review/SKILL.md) | Included | Report hypothesis support, contradictory observations and missing coverage from a saved SOC case. |
| [`supply-chain-cicd-workbench`](../plugins/vulnerability-management/artifact-security-workbench/skills/supply-chain-cicd-workbench/SKILL.md) | Included | Assess supplied lockfiles, CI configuration and provenance records. |
| [`threat-intelligence-enrichment`](../plugins/detection-hunting/threat-intelligence-enrichment/skills/threat-intelligence-enrichment/SKILL.md) | Included | Review normalized intelligence claims from a local artifact, including their provenance and coverage. |
| [`tls-crypto-workbench`](../plugins/vulnerability-management/artifact-security-workbench/skills/tls-crypto-workbench/SKILL.md) | Included | Assess exported TLS, mTLS and signing configuration. Typed certificate and signature verification uses the optional crypto dependency. |
| [`web-api-inventory-and-replay`](../plugins/offensive-security/web-api-assessment-workbench/skills/web-api-inventory-and-replay/SKILL.md) | Included | Count operations, methods and deprecated operations in a local OpenAPI or Swagger JSON document. |
| `workflow-capability-diagnostics` | Excluded | It inspects execution-host prerequisites and integration readiness. |

## Catalog changes after the Phase 1 review

Retirement introduced one source skill after the original 36 decisions.

| Source skill | Decision | Installed operation or reason for exclusion |
| --- | --- | --- |
| [`historical-contract-inspection`](../plugins/offensive-security/offensive-engagement-workbench/skills/historical-contract-inspection/SKILL.md) | Excluded | Provides source-level guidance for inspecting archived engagement records. The 38-skill install pack retains its existing offline readers. |

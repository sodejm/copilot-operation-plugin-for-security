# Cybersecurity Capabilities in COPS

COPS brings together practical, defensive cybersecurity tools and AI workflows into a single unified catalog. Instead of jumping between different plugin formats or vendor platforms, security engineers can discover, test, and run capabilities locally before deciding how to deploy them.

---

## Available Security Packages

COPS currently packages 25 specialized security plugins across defensive and offensive domains:

| Package | Category | Maturity | What it solves | Practical boundaries |
| :--- | :--- | :---: | :--- | :--- |
| **[Security Logging Advisor](../plugins/logging-telemetry/security-logging-advisor/README.md)** | Logging & Telemetry | **Stable** | Audits application codebases for missing audit trails, sensitive data leaks (PII, tokens), and CVE reachability. | Inspects local code and configs; does not ingest live SIEM streams or connect to runtime clusters. |
| **[SOC Investigation Workbench](../plugins/detection-hunting/soc-investigation-workbench/README.md)** | Detection & Hunting | **Beta** | Guides analysts through complex alert triage using competing hypotheses, question ranking, and evidence graphs. | Decision-support and reasoning framework; does not execute automated SOAR containment actions directly. |
| **[Sentinel Hunt Workbench](../plugins/detection-hunting/sentinel-hunt-workbench/README.md)** | Detection & Hunting | **Beta** | Authors, adapts, and stress-tests 12 defensive threat hunts across Microsoft Sentinel, Defender XDR, and Data Lake. | Checks reference invariants and query markers against synthetic fixtures; does not parse or execute KQL or connect to live customer tenants. |
| **[Attack Path Workbench](../plugins/detection-hunting/attack-path-workbench/README.md)** | Detection & Hunting | **Experimental** | Analyzes principal-rooted identity blast radius, conditional entitlement paths, multi-path choke points, and defensive hunting indicators across offline exports. | Operates offline with zero network calls by default; optional read-only adapters (`wiz_mcp`, `sentinel`, `splunk`, `azure`) are opt-in, fail-closed, and unverified for live integration. |
| **[Attack Surface Planner](../plugins/offensive-security/attack-surface-planner/README.md)** | Offensive Security | **Experimental** | Reconciles authorized rules-of-engagement scopes with local exports to create passive, bounded review plans. | Planning only; makes zero network calls, runs zero exploits, and requires human-signed authorization. |
| **[Kubernetes Assessment Workbench](../plugins/offensive-security/kubernetes-assessment-workbench/README.md)** | Offensive Security | **Experimental** | Reconciles an approved Kubernetes context, namespace scope, and selected surfaces with a sanitized local observation. | Local JSON only; reports uncertainty and cannot establish live cluster identity or authorize execution. |
| **[Offensive Engagement Workbench](../plugins/offensive-security/offensive-engagement-workbench/README.md)** | Offensive Security | **Experimental** | Validates authorized engagement scope and prepares reviewable action plans from local inputs. | Planning and intake only; no active engagement execution or live target testing. |
| **[Entra Identity Workbench](../plugins/identity-access/entra-identity-workbench/README.md)** | Identity & Access | **Beta** | Evaluates Entra ID role assignments, service principals, consent grants, and credential exposures. | Operates on offline tenant JSON exports; does not perform live Microsoft Graph mutations. |
| **[AD Assessment Workbench](../plugins/identity-access/ad-assessment-workbench/README.md)** | Identity & Access | **Experimental** | Maps scoped Active Directory relationships and candidate paths from offline exports. | Collector completeness and provenance determine reported coverage; no live directory or host validation. |
| **[Secrets Remediation Workbench](../plugins/identity-access/secrets-remediation-workbench/README.md)** | Identity & Access | **Experimental** | Builds redacted incident records and orders revocation, rotation, and validation steps from imported evidence. | Never emits secret values; imported records and fixture checks do not prove provider-side revocation or rotation. |
| **[Exposure Triage Workbench](../plugins/vulnerability-management/exposure-triage-workbench/README.md)** | Vulnerability Management | **Beta** | Prioritizes vulnerability triage by correlating advisory CVEs, SBOM components, and network reachability. | Bounded offline correlation; reachability indicates exposure potential, not confirmed live exploitability. |
| **[Exploit Validation Workbench](../plugins/vulnerability-management/exploit-validation-workbench/README.md)** | Vulnerability Management | **Experimental** | Preflights exact-version reproduction plans and hashes local advisory and case artifacts. | Validates untrusted metadata offline only; no provenance attestation, laboratory execution, observed effects, or cleanup proof. |
| **[Foundry Agent Harness](../plugins/offensive-security/foundry-agent-harness/README.md)** | Offensive Security | **Beta** | Rehearses synthetic agent/MCP authorization and normalizes OpenAI-, Azure-, AWS-, and GCP-shaped responses from deterministic offline fixtures. | No provider client, credential lookup, network call, hosted model, or live MCP integration; provider usage, billing, cancellation, and cleanup are not independently verified. |
| **[Detection Quality Workbench](../plugins/detection-hunting/detection-quality-workbench/README.md)** | Detection & Hunting | **Beta** | Validates detection syntax, regressions, and quality metrics across Microsoft Sentinel KQL and Splunk SPL. | Offline parser and regression engine; does not execute queries against live search clusters. |
| **[Patch Security Review](../plugins/vulnerability-management/patch-security-review/README.md)** | Vulnerability Management | **Beta** | Analyzes code patches and pull request diffs for dangerous patterns, authorization flaws, and regression risks. | Static diff inspection; does not execute dynamic application security or runtime exploit payloads. |
| **[Cloud Posture Workbench](../plugins/vulnerability-management/cloud-posture-workbench/README.md)** | Vulnerability Management | **Experimental** | Assesses imported Terraform, cloud, Kubernetes, and IAM configuration evidence. | Offline evidence cannot establish a live tenant's identity, deployed state, or enforcement. |
| **[Supply Chain CI/CD Workbench](../plugins/vulnerability-management/supply-chain-cicd-workbench/README.md)** | Vulnerability Management | **Experimental** | Reviews imported lockfiles, SBOMs, CI workflows, and provenance records for supply-chain risks. | Does not query registries or prove runtime reachability, build integrity, or current deployment state. |
| **[Network Segmentation Workbench](../plugins/vulnerability-management/network-segmentation-workbench/README.md)** | Vulnerability Management | **Experimental** | Compares imported policy, flow, DNS, packet, and reachability evidence with intended network boundaries. | Synthetic fixture playback does not prove deployed isolation or readiness of a required isolated laboratory. |
| **[TLS and Crypto Workbench](../plugins/vulnerability-management/tls-crypto-workbench/README.md)** | Vulnerability Management | **Experimental** | Reviews imported certificate chains, TLS records, JWTs, JWKS data, and OpenSSL output. | Does not probe live endpoints or prove that production clients and servers enforce the assessed policy. |
| **[Threat Intelligence Enrichment](../plugins/detection-hunting/threat-intelligence-enrichment/README.md)** | Detection & Hunting | **Experimental** | Enriches network, host, and hash indicators with provenance-tracked threat intelligence metadata. | Local offline correlation against cached feeds; live threat intelligence API calls require separate opt-in. |
| **[Telemetry Proof Pack](../plugins/logging-telemetry/telemetry-proof-pack/README.md)** | Logging & Telemetry | **Beta** | Correlates supplied synthetic marker records across source, Cribl routing, destination, query, and alert stages. | Requires a run manifest and JSON evidence exports; does not collect evidence or inspect live pipelines. |
| **[Incident Response Sandbox](../plugins/incident-response/incident-response-sandbox/README.md)** | Incident Response | **Experimental** | Rehearses containment workflows, calculates blast radius, and generates cryptographic execution receipts. | Approval-gated rehearsal only; does not execute destructive containment actions on live infrastructure. |
| **[Host Assessment Workbench](../plugins/offensive-security/host-assessment-workbench/README.md)** | Offensive Security | **Experimental** | Classifies imported Linux and Windows privilege-boundary observations and synthetic canary results. | Offline imports plus an opt-in local Windows collector with an assessment-owned lifecycle canary; reported crossings are not independently verified privilege escalation. |
| **[Web API Assessment Workbench](../plugins/offensive-security/web-api-assessment-workbench/README.md)** | Offensive Security | **Experimental** | Inventories and assesses imported HAR, OpenAPI, GraphQL, Postman, and API gateway records. | Offline analysis and fixture replay do not prove production authorization, rate limiting, or live endpoint behavior. |
| **[Compliance Posture Workbench](../plugins/governance-compliance/compliance-posture-workbench/README.md)** | Governance & Compliance | **Experimental** | Maps dated and versioned evidence to the registered SOC 2, CIS, and NIST control subset. | Separates supported, missing, stale, and unknown evidence; unregistered controls remain unsupported and imported evidence does not establish operating effectiveness. |

To inspect the real-time status of your local catalog from your terminal, run:

```bash
python3 -m cops list
```

---

## Operational Readiness Modes & Truth-in-Advertising

To maintain absolute integrity and avoid capability over-claiming, COPS reconciles all capabilities into four explicit operational readiness modes:

- **`planned`**: Specification, routing persona, or scoping defined; no autonomous runtime execution (e.g., scoping plugins, specialist agent routing personas, planned scenarios).
- **`import`**: Offline static file, code AST, git diff, or export manifest ingestion only; zero live service mutation (e.g., `security-logging-advisor`, `entra-identity-workbench`, `patch-security-review`).
- **`laboratory`**: Controlled offline simulation, synthetic event replay, or sandbox rehearsal without configured live-service access (e.g., `sentinel-hunt-workbench`, `foundry-agent-harness`, `incident-response-sandbox`). A bundled fixture demonstrates only the tested fixture path; it does not establish that a required isolated laboratory environment is provisioned or ready. The separate [laboratory gate](SERVICE_LABORATORY.md) tests disposable services, isolation, telemetry, and restoration. Its results apply to the exercised paths only; individual packages document their remaining boundaries.
- **`live-validated`**: Fully authorized, live-tested execution path against an authorized environment with cryptographic evidence receipt. Currently 0 capabilities claim live-validated, ensuring zero false claims.

To audit all 89 capabilities (25 plugins, 27 specialist profiles, 37 canonical scenarios) against truth-in-advertising rules:

```bash
python3 -m cops capabilities audit --check
python3 -m cops capabilities list
```

See the complete **[Capability Reconciliation Specification](../specs/capability-reconciliation.spec.md)** and machine-readable **[Capabilities Registry](../catalog/capabilities.json)**.

---


## The Three Capability Layers

Every security package in COPS is built from three complementary layers:

```mermaid
flowchart TD
    subgraph L3["3. Specialist Profiles (Judgment & Context)"]
        AG["Guidance for an AI assistant to coordinate workflows,<br/>ask clarifying questions, and assemble reports."]
    end

    subgraph L2["2. Reusable Skills (Workflows & Guidance)"]
        SK["Step-by-step operational workflows (SKILL.md)<br/>that tell an AI assistant exactly when and how to act."]
    end

    subgraph L1["1. Deterministic Tools (Code & Data Verification)"]
        TL["Fast, standard-library Python scripts and schemas<br/>that produce inspectable evidence without AI hallucination."]
    end

    L3 --> L2
    L2 --> L1
```

1. **Deterministic Tools**: Python scripts and strict JSON schemas that validate evidence, compute hashes, parse graphs, and check syntax deterministically. These do the heavy mathematical and data validation work without relying on LLM guesswork.
2. **Reusable Skills**: Structured operational recipes (defined in `SKILL.md` files conforming to the `agentskills.io` standard). These teach AI assistants *when* to trigger specific actions and *how* to guide analysts through complex workflows.
3. **Specialist Agent Profiles**: 27 profiles housed in [`agents/`](../agents/README.md) across offensive, defensive, forensics, identity, and governance domains. `python3 -m cops route` recommends a profile; starting an agent is a separate action in the host assistant:
   - **Offensive Security**: Penetration testing (`cops-pentest-specialist`), red team emulation (`cops-redteam-operator`), attack surface planning (`cops-attack-surface-planner`), offline Kubernetes context review (`cops-kubernetes-specialist`), Linux and Windows host assessment (`cops-host-specialist`), API security (`cops-api-security-specialist`), and AI red teaming (`cops-ai-adversary-specialist`).
   - **Defensive & Detection**: Microsoft Sentinel KQL engineering (`cops-sentinel-kql-engineer`), threat hunting (`cops-threat-hunter`), SOC alert triage (`cops-soc-analyst`), detection-as-code (`cops-detection-engineer`).
   - **Incident Response & Forensics**: Blast radius and containment rehearsal (`cops-incident-responder`), tamper-evident evidence capture (`cops-forensic-collector`), static malware triage (`cops-malware-analyst`).
   - **Identity & Exposure**: Entra ID and cloud IAM governance (`cops-identity-specialist`), offline Active Directory relationship assessment (`cops-ad-specialist`), secrets remediation (`cops-secrets-remediation-specialist`), SBOM CVE reachability (`cops-exposure-analyst`), cloud posture (`cops-cloud-posture-specialist`), network segmentation (`cops-network-segmentation-specialist`), software supply chain and CI/CD (`cops-supply-chain-specialist`), TLS and cryptography (`cops-tls-crypto-specialist`), secure code review (`cops-appsec-engineer`), and cyber threat intelligence (`cops-threat-intel-analyst`).
   - **Governance & Efficacy**: Purple team coordination (`cops-purple-team-coordinator`), audit telemetry architecture (`cops-logging-architect`), GRC compliance control auditing (`cops-compliance-auditor`).
   - **Triad Orchestration Plans**: A critical profile or `--critical` produces proposed roles (Primary Specialist + Domain Skeptic + Evidence Auditor) and handoff steps. The router does not start agents or execute the task; see the [routing and authorization boundaries](specialist-agents.md).

---

## MITRE ATT&CK & Attack Flow Coverage

COPS capability logic, queries, and investigation workflows are formally mapped to the MITRE ATT&CK Enterprise Matrix (pinned v18.0) and MITRE Attack Flow:

- **[MITRE ATT&CK Coverage Matrix](COVERAGE_MATRIX.md)**: Explore normalized technique mappings, coverage roles (detection, investigation, prevention, response), validation states, and known bypass confounders.
- **[Coverage & Attack Flow Guide](ATTACK_COVERAGE.md)**: Learn how to perform gap analysis separating missing telemetry from missing analytics, export STIX 2.1 Attack Flow bundles, and add new mappings.

---

## Expanding the Catalog

As COPS evolves, additional defensive domains are planned, including:
- **Threat Modeling**: Automated STRIDE and DREAD risk scoring from architectural specifications and component graphs.

The experimental workbenches above cover offline import and fixture paths for cloud posture, software supply chain, secrets, segmentation, cryptography, API security, and compliance. They do not claim live service validation or production enforcement.

If you would like to author a new capability, check out our **[Adding a Plugin Guide](ADDING_A_PLUGIN.md)** to learn about the manifest requirements, test conventions, and validation gates.

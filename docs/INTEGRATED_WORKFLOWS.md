# Integrated workflows

The six offline workflows evaluate saved evidence or bundled fixture profiles. Each stage produces a typed output and a portable ActionPlan snapshot.

| Workflow ID | Typed stage chain | Fixture profiles |
| --- | --- | --- |
| `leaked-credential-blast-radius` | Git history findings → identity and SOC evidence → exposure assessment → rotation/revocation checklist → evidence bundle | `vulnerable`, `corrected` |
| `cve-reachability-triage` | advisory and dependency evidence → call graph/runtime reachability → compensating controls → prioritized remediation | `vulnerable`, `corrected`, `limited` |
| `kubernetes-compromise-containment` | evidence snapshot → RBAC/service account review → proposed containment → modeled lab expectations → required authorized lab validation | `vulnerable`, `corrected` |
| `illicit-consent-remediation` | Entra grants, service principals and sign-ins → tenant-bound assessment → exact-grant proposal → modeled validation expectations | `vulnerable`, `corrected`, `limited` |
| `detection-rule-ci-validation` | telemetry replay → Sigma/KQL execution → attack and benign counts → evidence-backed detection report | `verified`, `detection_gap` |
| `pre-release-exposure-audit` | scoped DNS/service inventory → port and route checks → authentication checks → remediation report | `vulnerable`, `corrected`, `limited` |

## Catalog and playback API

The catalog is `catalog/workflows/catalog.json`. Each entry pins the canonical
digest of its workflow definition and every fixture. Validation rejects unsafe
paths, changed definitions or fixtures, invalid workflow graphs, missing or
mistyped inputs, undeclared output references, unsafe fixture targets, egress,
side effects, unregistered playback actions, unregistered specialist ownership,
and unregistered scenario IDs.

Catalog discovery, validation, and unsigned fixture playback use only the
standard library:

```bash
python -m cops workflow list
python -m cops workflow validate
python -m cops workflow playback leaked-credential-blast-radius --profile vulnerable
```

Ed25519 signing is optional and only needed when a caller passes an
`EvidenceBundleSigner`. Install the `crypto` extra before using that path:

```bash
python -m pip install ".[crypto]"
```

When the extra is unavailable, an explicitly requested signing path fails with
`evidence_signing_requires_cryptography` and returns no signed evidence.

Use the public functions from `cops.workflows.playback`:

```python
from cops.workflows.playback import (
    EvidenceBundleSigner,
    load_integrated_workflows,
    run_fixture_profile,
    run_offline_playback,
    validate_integrated_workflow_catalog,
)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

catalog = validate_integrated_workflow_catalog()
definitions = load_integrated_workflows()
report = run_fixture_profile("cve-reachability-triage", "limited")

# A caller that controls an Ed25519 key can sign the leaked-credential bundle.
# The report verifies integrity immediately but does not claim that the caller's
# public key is anchored to an external trust system.
signed = run_fixture_profile(
    "leaked-credential-blast-radius",
    "vulnerable",
    evidence_signer=EvidenceBundleSigner(
        key_id="evidence-key-2026",
        private_key=Ed25519PrivateKey.generate(),
    ),
)

# Ad hoc fixture inputs are also allowed when they satisfy the selected
# definition's declared input types.
report = run_offline_playback(
    "detection-rule-ci-validation",
    {
        "source_result": {
            "kind": "simulation", "ref": "simulation://credential-revocation"
        },
        "expected_telemetry": [{"field": "event", "value": "credential_revoked"}],
        "correlation_ids": ["corr-001"],
        "evidence_refs": ["evidence://simulation/001"],
        "time_window": {
            "start": "2026-01-01T00:00:00Z",
            "end": "2026-01-01T00:10:00Z",
        },
        "telemetry": [{
            "correlation_id": "corr-001", "event": "credential_revoked",
            "timestamp": "2026-01-01T00:05:00Z",
        }],
        "alerts": [{
            "alert": True, "correlation_id": "corr-001", "event": "credential_revoked",
            "timestamp": "2026-01-01T00:06:00Z",
        }],
        "attack_fixture": [{
            "correlation_id": "corr-001", "event": "credential_revoked"
        }],
        "benign_fixture": [{
            "correlation_id": "corr-benign", "event": "interactive_login"
        }],
    },
)
```

`run_offline_playback` returns `cops.integrated-workflow-playback/v1`. Its stage
records include the compiled ActionPlan snapshot, typed outputs, and a deterministic
evidence reference. This report is suitable for tests and demonstrations; it is
not an authorization record and does not execute a worker.

Playback evaluates each stage condition before resolving that stage's inputs or
calling its handler. A false condition records `skipped` with no outputs or
evidence. A stage whose dependency did not succeed does not run, and a workflow
output that is unavailable because a stage was skipped cannot be reported as a
completed success.

## Authorization and evidence boundaries

Catalog fixtures transform offline evidence. The [retirement decision](decisions/0002-lab-engine-retirement.md) records the status of the former worker and service chains.

Fixture reports state their evidence limits directly:

- Missing call graph or runtime evidence produces `insufficient_evidence` and
  never establishes non-exploitability.
- CVE evidence binds exact component name, ecosystem, version and source digest
  to the pinned advisory. Inventories must be complete and well formed. Runtime
  records need positive invocation counts, an execution ID, timestamp and evidence
  reference; loaded-module names alone are insufficient. Controls require the
  same component and advisory binding. The corrected profile returns
  `known_corrected_component`, limited to this advisory.
- The leaked-credential fixture bundle always carries a SHA-256 payload digest.
  Without a signer it reports `unsigned` and `live_signing_required: true`. With
  a caller-owned Ed25519 signer, it records and verifies the signature while
  reporting `caller_configured_unanchored` and
  `authenticity_established: false`; key trust remains external evidence.
  An unsigned bundle has no signature value, key ID, algorithm, or authenticity
  claim.
- Kubernetes containment playback only models proposed changes and expected lab
  checks. It reports `activity_performed: false`, never claims connectivity or
  cleanup verification, and returns `insufficient_lab_validation` when changes
  require an authorized laboratory run.
- Illicit-consent playback requires complete tenant-bound exports, unique IDs,
  in-window timestamps and evidence references. Grant `client_id` joins a service
  principal object ID; its `app_id` joins sign-ins. Principal-specific grants
  require the same user. For every assessed grant, the result's sorted, unique
  `evidence_refs` includes that grant, its matching service principal, and every
  matching assessed sign-in, including low-privilege or nonsuspicious records. It
  excludes principals and sign-ins unrelated to an assessed grant. Missing or
  conflicting evidence returns `insufficient_evidence` with no target or partial
  references. Risk labels and completeness are supplied assertions, and corrected
  flags support only `no_suspicious_consent_observed`. Playback models the expected
  identity and hunt package checks.
  It never reports either package as exercised and returns
  `insufficient_lab_validation` when a remediation proposal requires laboratory
  validation.
- Detection validation reports `verified_detection` only when actual telemetry
  and an alert each satisfy every expected telemetry predicate and share the
  expected correlation and time window. Missing logs are
  an `instrumentation_gap`; captured telemetry without the expected alert is a
  `detection_gap` with Sigma and KQL proposals. Missing evidence is
  `indeterminate`.
- Exposure evidence binds each scoped scheme, host, port and route to one DNS,
  connection and authentication observation. Each section must assert completeness;
  observations need references, timestamps inside the collection window and matching
  addresses. Missing, stale, duplicate or mismatched evidence remains insufficient.
  Authorized status 200 and anonymous status 401/403 support only
  `no_exposure_observed` for those endpoints. Anonymous status 200 requires action;
  redirects and failed authorized requests cannot establish coverage.

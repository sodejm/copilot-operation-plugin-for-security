# secrets-remediation-workbench offline walkthrough

Review supplied redacted credential-exposure evidence and compare offline correction fixtures.

This walkthrough uses only declared repository Python entrypoints. Review the
[operator playbook](../docs/PLAYBOOK.md) and the
[machine-readable playbook](../playbooks/offline-assessment.json) before running them.
The generator records commands as argv and does not execute them.

Run repository-root entrypoints from the repository root. Commands marked with the
package directory run from the exported package directory.

## 1. demo

Compare vulnerable, corrected, insufficient and benign synthetic evidence.

Working directory: `.`.

```text
python3 plugins/identity-access/secrets-remediation-workbench/scripts/demo.py
```

Expected evidence:

- the declared command exits successfully.
- reported results are limited to the supplied offline fixtures and metadata.
- Expected durable writes: `[]`.

## 2. validation-1

artifact-correction-playback

Working directory: `.`.

```text
python3 plugins/identity-access/secrets-remediation-workbench/scripts/validate_package.py
```

Expected evidence:

- the declared command exits successfully.
- reported results are limited to the supplied offline fixtures and metadata.
- Expected durable writes: `[]`.

## 3. authored-offline-1

Run a preserved command from docs/offline-assessment.md.

Working directory: `plugins/identity-access/secrets-remediation-workbench`.

```text
python3 scripts/demo.py
```

Expected evidence:

- the declared command exits successfully.
- reported results are limited to the supplied offline fixtures and metadata.
- Expected durable writes: `[]`.

## 4. authored-offline-2

Run a preserved command from docs/offline-assessment.md.

Working directory: `plugins/identity-access/secrets-remediation-workbench`.

```text
python3 scripts/assess.py --input examples/input.json --as-of 2026-10-15T12:00:00Z
```

Expected evidence:

- the declared command exits successfully.
- reported results are limited to the supplied offline fixtures and metadata.
- Expected durable writes: `[]`.

## 5. authored-offline-3

Run a preserved command from docs/offline-assessment.md.

Working directory: `plugins/identity-access/secrets-remediation-workbench`.

```text
python3 scripts/report.py --input examples/input.json --as-of 2026-10-15T12:00:00Z --report-id report-demo --engagement-id eng-demo --scenario-id COPS-DEMO --result-id res-demo --target fixture:secrets-demo
```

Expected evidence:

- the declared command exits successfully.
- reported results are limited to the supplied offline fixtures and metadata.
- Expected durable writes: `[]`.

## Corrected and insufficient paths

The preserved authored playback reads `examples/correction-cases.json`, which
contains vulnerable, corrected, insufficient, and benign comparison cases. A
corrected result demonstrates only the fixture transition. An insufficient result
must remain incomplete; it must not be promoted to live or production evidence.
See the [authored offline walkthrough](../docs/offline-assessment.md).

## Cleanup and reset

The declared entrypoints have no durable output destination in their argv.

Inspect package changes from the repository root:

```text
git status --short -- plugins/identity-access/secrets-remediation-workbench
```

Restore or delete only files created by the walkthrough. Do not reset unrelated work.

## Limits

- The built-in rules inspect bounded supplied artifacts; absence of findings does not establish safety.
- Worker execution and live revocation verification are retired; results describe supplied evidence only.
- Only documented local input formats are supported; external acquisition is not verified.
- Offline inspection cannot establish live provider or production readiness.
- History evidence must be supplied as redacted local JSON; this package does not collect Git objects or history.
- Provider revocation and rotation are external review assertions, not verified provider actions.
- Content hashes establish internal integrity only, not source authenticity or authorization.
- The laboratory and execution engine are retired; these entrypoints process local evidence only.
- These offline commands do not establish source authenticity or permission for live actions.

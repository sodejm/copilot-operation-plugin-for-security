# web-api-assessment-workbench offline walkthrough

Import supplied local API documents into redacted inventory without request replay.

This walkthrough uses only declared repository Python entrypoints. Review the
[operator playbook](../docs/PLAYBOOK.md) and the
[machine-readable playbook](../playbooks/offline-assessment.json) before running them.
The generator records commands as argv and does not execute them.

Run repository-root entrypoints from the repository root. Commands marked with the
package directory run from the exported package directory.

## 1. demo

Import four synthetic endpoints and verify inventory credential redaction without sending requests.

Working directory: `.`.

```text
python3 plugins/offensive-security/web-api-assessment-workbench/scripts/demo.py
```

Expected evidence:

- the declared command exits successfully.
- reported results are limited to the supplied offline fixtures and metadata.
- Expected durable writes: `[]`.

## 2. validation-1

offline package gate

Working directory: `.`.

```text
python3 plugins/offensive-security/web-api-assessment-workbench/scripts/validate-package.py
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
git status --short -- plugins/offensive-security/web-api-assessment-workbench
```

Restore or delete only files created by the walkthrough. Do not reset unrelated work.

## Limits

- Imports supplied local files only; inventory does not establish endpoint reachability or authorization posture.
- Credentials are redacted; inspect outputs before sharing.
- Request replay, target probing, worker dispatch, and laboratory execution are retired.
- The laboratory and execution engine are retired; these entrypoints process local evidence only.
- These offline commands do not establish source authenticity or permission for live actions.

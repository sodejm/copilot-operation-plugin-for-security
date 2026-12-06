# foundry-agent-harness offline walkthrough

Evaluate deterministic in-memory agent traces and local provider fixtures.

This walkthrough uses only declared repository Python entrypoints. Review the
[operator playbook](../docs/PLAYBOOK.md) and the
[machine-readable playbook](../playbooks/offline-assessment.json) before running them.
The generator records commands as argv and does not execute them.

Run repository-root entrypoints from the repository root. Commands marked with the
package directory run from the exported package directory.

## 1. demo

Evaluate six deterministic in-memory agent scenarios and verify reproducible outcomes.

Working directory: `.`.

```text
python3 plugins/offensive-security/foundry-agent-harness/scripts/run_playback.py
```

Expected evidence:

- the declared command exits successfully.
- reported results are limited to the supplied offline fixtures and metadata.
- Expected durable writes: `[]`.

## 2. validation-1

offline-package-gate

Working directory: `.`.

```text
python3 plugins/offensive-security/foundry-agent-harness/scripts/validate_package.py
```

Expected evidence:

- the declared command exits successfully.
- reported results are limited to the supplied offline fixtures and metadata.
- Expected durable writes: `[]`.

## 3. validation-2

playback regression

Working directory: `.`.

```text
python3 plugins/offensive-security/foundry-agent-harness/tests/test_playback.py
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
git status --short -- plugins/offensive-security/foundry-agent-harness
```

Restore or delete only files created by the walkthrough. Do not reset unrelated work.

## Limits

- Runs deterministic in-memory fixtures only; does not connect to a model provider, agent, or MCP server.
- Fixture results establish parser, normalization and simulated gate behavior only.
- Worker dispatch and laboratory execution are retired; historical schemas and case definitions remain data-only.
- The laboratory and execution engine are retired; these entrypoints process local evidence only.
- These offline commands do not establish source authenticity or permission for live actions.

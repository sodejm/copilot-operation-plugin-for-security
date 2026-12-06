# Versioned workflows and offline playbacks

COPS workflows are strict, typed directed acyclic graphs. The retained interface
validates definitions, previews stages, compiles static `ActionPlan` contracts,
and evaluates supplied local evidence. It does not launch workers, consume
execution approvals, invoke connectors, or provision laboratories.

## Validate a definition

The Python contract is exposed from `cops.workflows`. Parse untrusted JSON with
`WorkflowDefinition.from_dict(document)`. Its machine-readable contract is the
[workflow definition schema](../catalog/schemas/workflow-definition.schema.json).

The parser rejects unknown fields, invalid types, duplicate or missing
dependencies, cycles, missing outputs, incompatible bindings, unresolved workflow
outputs, and definitions that exceed declared stage or attempt budgets. Targets,
specialists, tools, versions, and actions are literal values; inputs cannot
interpolate a different target. Optional stage inputs need a typed default or an
`exists` condition on that input.

Bindings supply a literal `value`, `workflow.input.<name>`, or
`stage.<stage-id>.output.<name>`. Referenced upstream stages must also appear in
`depends_on`. Conditions support `exists`, `eq`, and `not_eq`.

## Inspect and play back local evidence

From the repository root with Python 3.14 or newer:

```bash
python3 -m cops workflow list
python3 -m cops workflow validate
python3 -m cops workflow preview leaked-credential-blast-radius
python3 -m cops workflow playback leaked-credential-blast-radius --profile vulnerable
```

Use `--input local-inputs.json` instead of `--profile` to supply a typed local
workflow input document. Playback reads the evidence and evaluates registered
static stages; it does not perform the actions described by the plan. See
[integrated workflows](INTEGRATED_WORKFLOWS.md) for fixture profiles and their
evidence limits.

`cops.workflows.compilation.compile_action_plan(definition, run_id, stage_id,
resolved_inputs, created_at, attempt=1)` creates the corresponding immutable
`ActionPlan`. The digest binds the definition, run, stage, attempt, resolved
inputs, target, action, limits, and metadata. A matching digest demonstrates
contract identity; it does not grant execution authority.

## Interpret results and historical interfaces

Purple-team evaluation preserves instrumentation gaps, detection gaps, verified
detections, and indeterminate evidence. Supplied records must satisfy the expected
predicates, correlation IDs, and time windows; a related alert alone is insufficient.
Offline fixtures do not prove deployed detection or enforcement.

The former workflow runner, checkpoint/resume engine, and laboratory interfaces
are removed. For their pinned source and historical contracts, use the
[retirement record](decisions/0002-lab-engine-retirement.md).

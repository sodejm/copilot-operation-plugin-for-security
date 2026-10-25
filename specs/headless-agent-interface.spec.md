# Headless operation interface

## Scope and boundaries

COPS exposes a versioned, standard-library operation service through a JSON CLI
and an optional local stdio MCP adapter. Conversation, model selection, peer-agent
launch, and clarification remain in the harness. No remote MCP listener is added.
The first release covers the ten existing offline artifact assessments and SOC
validate, next, handoff, import, revise, and report operations. Existing CLIs remain
compatible. This is pilot operation coverage, not package-wide feature completion.

## Contracts

- Discovery is inert: it imports no assessment/SOC payload, executes no package
  command, installs nothing, and starts no worker or network connection.
- Declarations bind an immutable operation ID/version to a reviewed implementation,
  input/output schemas, owner, feature/skill references, effects, limits and retry
  semantics. Runtime dispatch is an explicit allowlist, never a supplied import path.
- Invocation accepts one bounded strict JSON object with `schema_version:
  cops.operation-request/v1`, `operation_id`, optional `request_id`, and `arguments`.
  Results use `cops.operation-result/v1` and `succeeded`, `needs_input`, `blocked`,
  `approval_required`, `partial`, or `failed`. Invocation success is not a security
  verdict. Errors contain stable codes, not exception text or supplied evidence.
- Tool arguments contain inline JSON/encoded sample bytes, never a host path,
  command, Python module, executable, output destination, or network destination.
  Strings *inside evidence* remain uninterpreted data, including apparent paths.
- All pilot operations are bounded local transformations, including SOC import and
  revise: they return snapshots and write no files. Callers retain snapshots and
  may safely retry. They confer no live query, sample execution, or mutation authority.
- Exploratory work requires only a task. Artifacts, context, and informal peer notes
  are optional. It requires no Engagement, ActionPlan, recipient or workflow DAG.
  Escalation returns a proposal requiring the separate exact-plan execution path;
  neither free text nor an exploratory result can satisfy approval. Existing strict
  SpecialistHandoff, ActionPlan, worker and single-consumption contracts are unchanged.
- Cancellation prevents admission or suppresses a result at a cooperative boundary.
  A running pure transformation may finish in its thread; no cancellation/rollback
  of external effects is claimed. Recovery is resubmission of caller-owned inputs.
- MCP uses the maintained optional Python SDK, schema-specific tool names and the
  same service/schema validation as the CLI. Only stdio is exposed. The adapter
  bounds request frames and serialized output; no startup logs enter stdout.

## Distribution and evidence

A deterministic headless bundle includes the service, reviewed Python runtime,
schemas and SOC dependency with a hash inventory. It runs without the source
checkout from an unrelated directory. Per-package feature-operation manifests and
a catalog report distinguish pilot coverage from packages not yet mapped, and
never promote synthetic tests to live-provider or host-installation validation.
Behavioral tests, malformed-input controls, missing-prerequisite rejection,
exploratory escalation, cancellation/retry, SDK client/server exchange and exported
bundle tests run under repository-owned validation. No credentials or approval
signing material for execution approval enter the operation service. The existing
SSH client necessarily loads supervisor-verification configuration; that is not
an execution-approval signing key.

## Durable local lifecycle extension

The optional installation-owned runtime configuration supplies a private state
directory, installed repository root, and named controlled plans with pinned worker
and SSH inventory. No tool accepts those filesystem paths, worker destinations,
commands, signing material, or ActionPlan documents. Discovery does not open the
database or load the runtime configuration. Unconfigured lifecycle calls block.
Pure ad hoc calls remain stateless and do not require this configuration.

- `cops.run.create` durably accepts one existing pure operation request and an
  optional idempotency key. It does not execute it. Same-key/same-request submission
  returns the same run; changed inputs conflict. Recursive lifecycle submission is
  forbidden. Run records bind the operation declaration and accepted inputs.
- `cops.run.resume` atomically claims one attempt, releases the database lock, then
  dispatches. `status`, `cancel`, and `recover` are separate calls. Persisted leases
  prevent concurrent admission. An expired uncancelled pure attempt may be retried;
  an expired pure attempt with cancellation intent becomes terminal `cancelled`,
  clears its lease and suppresses payload/evidence without another handler call.
  An expired controlled attempt remains `uncertain`, even with cancellation intent,
  and cannot be automatically replayed.
  No lease expiration proves that a remote process stopped.
- Queued cancellation is terminal. Running cancellation is a request, not proof of
  termination or rollback. Pure cancelled results are suppressed. A verified remote
  result is retained even if cancellation was requested, so observed effects are
  not discarded. Interrupted transport requires inspection of persisted status.
- `cops.controlled.preview` returns an exact plan digest, bounded metadata preview
  and binding digest, not raw operation arguments. The independent signer reads
  the full snapshot from operator-owned configuration.
  `submit` accepts only its opaque plan reference and optional idempotency key;
  `resume` takes an opaque authorization ID separately. The runtime never creates
  or signs authorizations. The existing SSH dispatcher and worker perform exact-plan,
  expiry, scope, budget, worker and single-consumption checks. The local ledger also
  prevents concurrent reuse of an authorization ID. Plan/worker binding changes
  block old runs before dispatch. Unknown remote effects remain uncertain, with
   authenticated reconciliation and cancellation intent through the SSH lifecycle
   protocol. Only verified completion or verified cancellation before dispatch can
   resolve uncertainty. A fresh `not_found` is not a result: exact resume is allowed
   only under the lifecycle specification's immutable binding and one-use authority
   guarantees. Cancellation tombstones are bounded to their remote journal, not
   proof about historical effects in a replaced store. Changed-store evidence
   preserves uncertainty and cancellation-requested runs cannot retry.
   Free text and peer results cannot clear uncertainty.
- State is owner-only POSIX SQLite in an owner-only directory, with no-follow
  directory/file checks, bounded documents, row count and reserved output capacity.
  Unsupported platforms fail closed for persistence; existing pure tools remain
  usable. State is not authenticated against its own administrator.

## Delegation and completeness extension

Optional delegation binds a task, scope alias, selected specialist, installed product
skill digest and permitted operation to a stored opaque delegation ID. Product skills
resolve before contributor fallbacks. A response must match the exact binding and
operation contract, be accepted once, and pass current implementation revalidation.
It remains untrusted peer evidence, never execution proof or authority. Task-only
work and informal notes do not need this protocol.

Feature inventory covers each product skill, its numbered workflow steps, and each
statically declared public Python CLI subcommand. Every row records source digest,
reference and headless status: implemented, externally_delegated,
blocked_by_prerequisite or unsupported. Dynamic CLI declarations are explicitly
unresolved, not silently omitted. Only reviewed operation mappings establish
implemented status; reasoning and unmapped CLI steps do not become implementations
because their files exist. Generation/validation catches new or changed inventory
and preserves false package-completion states while unsupported work remains.
Remote hosting, live-provider qualification and independent review remain separate.

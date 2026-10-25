# Remaining local headless implementation

Execution continues natively on `codex/headless-operation-interface`, preserving the
uncommitted pilot based on `6848fd97`. The parent-approved phase-1 continuation
authorizes an operational local checkpoint after validation. No hosted writes or
deployment are authorized. This refines the accepted scope rather than restarting design.

**Goal:** add recoverable local runs, approval-bound worker dispatch, optional bound
delegation and honest package feature traceability without rigid exploratory setup.

**Architecture:** SQLite owns atomic admission and durable observations; existing
pure handlers and authenticated SSH execution remain the implementations. Runtime
configuration is operator-owned, never part of tool arguments. The harness owns
conversation and peer launch. Remote hosting is deferred.

**Spec:** `specs/headless-agent-interface.spec.md`.

## Work units and acceptance

1. `cops/operations/runs.py`, `runtime.py`, `controlled.py`: test idempotent
   submission, competing resume, cancellation, expired leases, restart, changed
   bindings, signed authorization expiry/replay and crash-after-consumption.
   Run `pytest tests/test_operation_runs.py tests/test_controlled_operations.py`.
2. Extend catalog/service/CLI/MCP with named lifecycle tools and installation-only
   configuration. Pure calls remain optional and discovery inert; MCP annotations
   reflect real durable/network effects. Test actual client exchange and exported
   runtime recovery in `tests/test_cops_mcp.py` and distribution tests.
3. `delegation.py`: optional installed product-skill binding and one-use peer-result
   validation. Test changed skills, scope/operation substitution and duplicate
   responses; informal work requests remain unaffected.
4. `inventory.py` and metadata generator: inventory skill workflows and public CLI
   declarations with source digests and explicit headless support states. Validate
   complete inventory coverage without claiming unsupported work implemented.
5. Update specs, BDD, architecture, security, operations, contributor and package
   guidance. Run focused gates, lint, then repository-owned `make check`.

## Review focus

- Lease expiration never proves absence of remote effects.
- Cancellation racing completion must preserve verified remote observations.
- No model/peer-supplied field can supply a path, executable plan or authority.
- Persisted idempotency conflicts and authorization reuse fail before dispatch.
- Source inventory coverage and implementation coverage are distinct claims.

## Local checkpoint

The following is historical pilot evidence, not current phase-1 validation.
Implemented on the existing dedicated branch; changes were uncommitted at that checkpoint.
The original pilot and unrelated worktrees were preserved. New modules own local
run state, installation-only configuration, controlled dispatch, optional peer
bindings and source inventory; existing worker/approval primitives are unchanged.

Validation on macOS with Python 3.14.9:

- `make check-headless PYTHON=.venv/bin/python`: 99 passed, including actual SDK
  exchange, exported-runtime restart and process exit after approval consumption.
- Scoped `ruff check`: passed.
- `make check PYTHON=.venv/bin/python`: passed, including all package-declared
  checks and the repository test suites; platform-specific skips are not native
  Windows/Linux isolation evidence.
- Generated inventory: 30 operations; 371 source entries, comprising 16 mapped
  product operations, 53 harness-delegated skills and 302 unsupported/unresolved
  steps/CLI entries. This is not package-wide feature completeness.

External blockers remain explicit: no remote status/reconciliation endpoint, no
provisioned live worker/provider qualification, no hosted CI or independent human
review evidence, and no remote MCP deployment request. Do not add an unauthenticated
reconciliation override to bypass these gaps.

Next action: review the uncommitted implementation and use `catalog/features.json`
to select and review package-specific typed bindings for the remaining source entries.

## Parent-approved phase-1 correction

The current continuation preserves not-found as uncertainty, never terminal proof.
Only fresh authenticated completion or cancellation before dispatch can resolve it.
Explicit resume may retry the original immutable run/plan/worker/deployment and
authorization after fresh matching not-found only through the trusted SSH worker's
atomic one-use authority gate. Consumed/unknown authorization, changed binding or
store, stale/invalid observations and other nonterminal states remain uncertain or
blocked. Tests must cover both pre-dispatch recovery and lost reply plus replaced
remote journal after authority consumption. Rebound fixture supervisors receive an
explicit worker; production control-only services cannot execute.

Scope: repair the existing local ledger/runtime and remote lifecycle integration,
corresponding tests/specs/Gherkin and directly affected security/operations docs.
Preserve unrelated staged/untracked pilot files. Run focused tests, then
`make check-headless PYTHON=.venv/bin/python` and `make check PYTHON=.venv/bin/python`.
Live worker/provider qualification and independent human review remain unclaimed.

Current phase-1 evidence on macOS/Python 3.14.9:

- The supplied combined reproduction initially had 14 failures and 12 passes.
- Focused local run, controlled, remote status/cancellation/reconciliation and
  headless Gherkin suites: 51 passed, including changed execution limits and
  endpoint/host-pin drift across runtime restart.
- `make check-headless PYTHON=.venv/bin/python`: 127 passed, 1 skipped (Linux
  `SO_PEERCRED` control-process acceptance is unavailable on this kernel).
- Scoped Ruff, documentation validation and diff whitespace validation passed.
- One `make check` attempt exceeded the runner's 120-second timeout after package
  gates; the next complete run passed. The final frozen-code run is recorded in
  the local checkpoint and workboard handoff, not inferred from these earlier runs.

Recovery preserves unresolved local/remote journals and independent authority
history. A local code revert cannot undo provider effects. The checkpoint covers
phase-1 runtime/lifecycle paths; the remaining intentional pilot work stays local
and is not an independently shippable, clean-tree release claim.

## Parent-approved phase-1 cancellation follow-up

Persist cancel-before-admission as a full-binding/principal cancelled tombstone in
the existing remote journal schema. Use the admission IMMEDIATE transaction for
atomic arbitration, retain idempotent matching cancellation and deny mismatches.
Reserve the authorization ID and count tombstones against the existing 256-row cap;
capacity failure must not acknowledge successful remote cancellation. Keep status
not-found non-persistent and running/completed observations truthful.

A tombstone proves cancellation only within its journal, not historical effects in
an undetected replacement. Later changed-store evidence preserves local uncertainty;
never retry a cancellation-requested run. Recover an expired cancelled pure lease
to terminal cancelled without another handler call, clear its lease and suppress
payload/evidence. Preserve uncancelled pure retry and controlled uncertainty.
Direct claim rejection must commit terminal recovery rather than roll it back.

Regress both transaction orderings using deterministic coordination, delayed
execution, authenticated observations, reopen, repeats, binding/principal conflicts,
authorization reservation, capacity failure, status-only absence, recover/resume/
direct claim and late results. Update the lifecycle/headless specifications,
executable Gherkin and operations/security documentation. Run focused tests,
`make check-headless PYTHON=.venv/bin/python`, `make check PYTHON=.venv/bin/python`,
scoped lint/documentation/private-data checks, then create a new scoped signed
checkpoint without amending the previous one. Independent human review and native/
live qualification remain pending. Preserve the unrelated pilot work and journals;
a code revert cannot undo historical effects or clear persisted cancellation intent.

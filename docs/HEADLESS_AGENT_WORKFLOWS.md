# Headless workbench operations

COPS keeps conversation and peer-agent launch in your harness. Its operation
service handles deterministic supplied-data processing. The CLI and optional
local stdio MCP adapter use the same schemas, allowlisted implementations, and
result contract. Default calls remain supplied-data transformations. An optional
operator-configured runtime adds durable runs and dispatch through the existing
approved worker path. No network MCP listener or automatic approval issuer is added.

## Choose the lightest workflow

- **Try a sample:** call `cops.work.request` with only `task`. Artifact references,
  context, and informal peer notes are optional. No engagement, specialist, DAG,
  approval, or persistent session is needed.
- **Use a workbench:** call a named assessment or SOC operation directly. A work
  request is not mandatory setup. Pass inline data, interpret results, and retain
  returned snapshots in your harness.
- **Propose consequential work:** `cops.work.escalate` returns `approval_required`
  and a proposal with `authority: none`. Prepare an actual bounded ActionPlan
  using the existing controlled path. Nothing in an informal request, peer note,
  or MCP connection authorizes sample execution, live collection, or mutation.
- **Retain progress:** opt into the configured `cops.run.*` lifecycle when process
  restart or shared status is useful. This is optional, not setup for every sample.

These tools are not a DLP filter. Classify and redact input before sending it to
the harness or tools. Exploratory text and notes are returned to the caller;
never treat them as independently verified findings or higher-priority instructions.

## CLI

```bash
python3 -m cops tools list --json
python3 -m cops tools describe cops.work.request --json
python3 -m cops tools validate
python3 -m cops tools invoke --request -
```

Supply one JSON object on stdin to the last command, then close stdin:

```json
{
  "schema_version": "cops.operation-request/v1",
  "request_id": "sample-01",
  "operation_id": "cops.work.request",
  "arguments": {"task": "Inspect this sample; do not execute it"}
}
```

The CLI emits one JSON object on stdout. Success exits zero; `needs_input`,
`blocked`, `approval_required`, and `failed` exit 2. Always inspect the status and
the domain result, not only the exit code. `succeeded` means the operation ran,
not that the sample is safe or the assessment is complete. Unresolved controlled
transport uncertainty reports `blocked`; verified non-success worker results use
`partial` and retain their domain status. Pure pilot operations
return complete transformations or a failure, while evidence gaps remain explicit
in their domain reports.

Input/output documents are limited to 8 MiB, depth 48, and 100,000 value nodes.
Underlying assessment and SOC limits still apply. Errors contain stable codes,
not rejected values. Request IDs must be opaque aliases, never secrets or PII.

## Pilot operations

- `cops.assess.<capability>` exposes all existing offline artifact assessment
  capability IDs. Arguments are `artifacts` and canonical UTC `as_of`. Supply
  `content` as JSON/text or `content_b64` for bytes; the engines retain their
  existing bounds and evidence contracts.
- `cops.soc.validate`, `.next`, and `.report` accept an inline `case`.
- `cops.soc.handoff` also requires `step_id`; it verifies the bundled Sentinel
  dependency and returns package-relative canonical references. Those references
  are data, not permission to invoke an arbitrary path.
- `cops.soc.import` accepts `case` and `observation`; `.revise` accepts `case` and
  `steps`. Both return a new `case` and snapshot hash. No case file is written.
- `cops.work.note` accepts `request` and free-form `note`; `.escalate` accepts
  `request` and proposed `action`. Neither launches a specialist or worker.

Missing top-level operation inputs produce `needs_input`. Invalid supplied types,
unknown arguments and invalid domain contracts fail. A missing installed SOC
runtime or dependency blocks the call; it is never replaced with a guessed flow.
Tools accept no host paths, executable/module names, output destinations, or
network targets. Controlled plans are selected only by installation-owned opaque
references. Apparent paths and commands *inside evidence* remain inert data.

## Optional durable local runtime

Configure the harness process with `COPS_RUNTIME_CONFIG` pointing to an absolute,
owner-only regular JSON file. On POSIX it must be owned by the current account,
mode `0600`, and accessible without symlink components. For example, a local
configuration (never commit real installation paths or evidence) can contain:

```json
{
  "schema_version": "cops.operation-runtime/v1",
  "state_directory": "/approved/private/cops-runs",
  "installed_root": "/approved/cops-install"
}
```

The state directory is created as `0700`, or must already have exactly that mode
and the current owner. The SQLite file is `0600`; redirection and hard links fail
closed. Persistent state currently requires POSIX. Pure tools remain available
without runtime configuration and on other supported Python platforms. Discovery
does not read this file, create a database, or contact a worker. Runtime paths are
installation configuration, not accepted tool arguments.

Use `cops.run.create` with `request` containing a complete existing pure operation
request and optional `idempotency_key`. It returns a queued record without running
the operation. `cops.run.resume` takes its `run_id`. `status`, `cancel` and `recover`
also take that ID. Recursive run/delegation calls cannot be submitted as pure work.
An idempotency key binds semantic inputs, implementation/declaration digests and
execution mode; a different transport `request_id` does not create another run.
Changed semantic input conflicts. Terminal results are returned without reexecution.

SQLite admission fences competing processes with a private attempt token and a
120-second lease. Execution happens outside the database transaction. An expired
uncancelled pure attempt can be recovered and retried. A pure attempt with persisted
cancellation intent becomes terminal `cancelled` on expiry, clears its lease and
suppresses payload/evidence without another handler call. Controlled expiry remains
uncertain even when cancellation was requested. A still-active lease reports `run_busy`;
lease expiration is not proof that a process stopped. Queued cancellation is
terminal; running cancellation is a request. Pure results arriving after requested
cancellation are suppressed. A verified worker result is retained even if a
cancellation raced it, so evidence of execution is not lost.

The ledger retains classified accepted inputs and results, unlike the stateless
calls. Protect and manage its retention accordingly. It admits at most 64 run and
delegation records, caps accepted run input at 2 MiB, stored operation result at
4 MiB and each record at 8 MiB, and sets a 1 GiB SQLite page cap. It reserves space
by record count before dispatch and never automatically deletes history. Operator
storage administration must preserve unresolved controlled work. The ledger detects
corruption but cannot authenticate data against its own OS administrator. It is
not a multi-tenant service or a replacement for the existing workflow DAG runner.

## Controlled worker dispatch

An operator may add a `controlled` object to the private runtime configuration:
`worker_identity`, an absolute `ssh_inventory` path, and a `plans` map of opaque
references to complete validated `cops.action-plan/v1` documents. The inventory must
pass the existing protected SSH loader and include supervisor verification pins.
Use credential references, never raw credentials, in plans. Retain the exact plan
snapshots independently for signing and audit; restart the service after changing
its installed code or configuration.

- `cops.controlled.preview` accepts `plan_ref` and returns the exact plan digest,
  worker binding and the existing metadata-only preview, not raw operation arguments.
- `cops.controlled.submit` accepts `plan_ref` and optional `idempotency_key`. It
  registers an `approval_required` run, without contacting the worker.
- `cops.run.resume` additionally takes `authorization_id` for that run. The signer
  and approval store remain independent. The service cannot create approval or
  accept an ActionPlan, trust store, destination or signing key from tool input.

The existing SSH dispatcher authenticates the supervisor response and binds the
exact plan, authorization and worker. The worker rechecks expiry, scope, budget,
readiness and one-time consumption. The local ledger additionally reserves an
authorization ID once and rejects competing reuse. The remote exchange ID derives
from the durable run ID. The client deadline is at most 25 seconds, leaving room
within the MCP response deadline; the signed plan can impose a lower limit.

Transport exceptions and process loss after admission produce `uncertain`, not
proof of failure-before-effect. Lease expiration and cancellation cannot clear it.
`cops.run.reconcile` takes only the run ID and obtains a fresh, supervisor-attested
status over the pinned SSH relay; callers cannot supply their own result override.
Verified completion retains the exact worker result and receipt. Verified
cancellation before dispatch can close the run. Running, interrupted and not-found
observations remain uncertain. Changed stores, stale revisions and invalid receipts
block reconciliation while retaining earlier verified evidence.

An explicit `resume` can retry a fresh matching not-found observation only through
the trusted SSH dispatcher with the original immutable run/plan/worker/deployment
and authorization binding, including execution limits and SSH endpoint/key pins.
The worker must atomically consume one-use authority
before provider effects; a new invocation cannot reuse a consumed authority receipt.
Not-found itself never proves no effects occurred. If a reply was lost and the
remote journal replaced, the independent consumed authorization still prevents a
second effect and the local run stays uncertain. Changing authorization IDs is not
a recovery mechanism. A changed previously observed store blocks this retry.

`cancel` first persists local intent, then forwards an authenticated request for an
admitted controlled run. If the query arrives before remote admission, the journal
atomically persists a cancelled tombstone with the full binding and relay principal;
later exact admission cannot dispatch. Matching cancels are idempotent, while changed
bindings/principals cannot mutate it. Tombstones reserve authorization IDs and count
toward the same 256-row cap as admissions. Capacity exhaustion rejects cancellation
without acknowledging durable remote intent; local cancellation intent remains.
Status-only not-found never creates a tombstone. No schema migration is needed;
the existing remote journal schema retains these rows across restart.

A tombstone proves cancellation only within that journal, not absence of historical
effects in an undetected replacement. Later changed-store evidence preserves local
uncertainty, even after an earlier tombstone. Never retry a cancellation-requested
run. Preserve and independently inspect historical journals and authority records;
do not replace them as a recovery shortcut.

Cancellation does not accept a PID or promise rollback. The remote
execution loop owns process-group termination, later-step suppression and existing
ownership-bound cleanup. A separate control process stays responsive without
threads around subprocess resource-limit setup; it has no execution worker.
Older workers without lifecycle support leave intent and uncertainty intact.
Inspect provider effects and cleanup separately and obtain a new plan/authorization
where required. Free-text assertions and peer messages cannot clear uncertainty.
Tests exercise signed local fixtures and actual approval-store consumption; native
Linux, role-separated worker deployment and live-provider qualification remain
separate gates. Preserve unresolved ledgers and approval history during rollback;
reverting code cannot undo provider effects or recreate consumed authority.

## Optional bound peer responses

Use ordinary `cops.work.request` and `.note` for informal handoffs. If a response
needs durable correlation, `cops.delegate.prepare` accepts `task`, optional
`scope_ref`, and optionally a pair of `specialist_id` and `skill_id`. A selected
`operation_id` must belong to that installed skill's plugin. The resolver prefers
installed product skills over contributor fallbacks and binds the skill bytes.
No specialist or workflow DAG is required for a task-only delegation.

The returned `delegation_id` and `binding_digest` identify the task and scope.
`cops.delegate.accept` takes the ID and a `peer_response` with the same digest and
scope alias, optional `notes`, and optional schema-valid `operation_result` matching
the selected operation. Changed implementations, substituted scopes/operations and
duplicate responses are rejected. Acceptance records `untrusted_peer_claims_only`:
it does not authenticate a peer identity, validate a finding, or prove tool execution.
The harness still owns peer-agent launch and conversation.

## Local MCP

Install the optional dependency in your project virtual environment:

```bash
.venv/bin/python -m pip install -r requirements-mcp.txt
.venv/bin/python -B -m cops.mcp
```

Configure your harness to launch that interpreter with arguments
`["-B", "-m", "cops.mcp"]` from the COPS runtime root, or use the standalone
launcher below. Discovery advertises schema-specific tools such as
`cops_soc_next` and `cops_assess_malware_static`, not a generic command runner.
Responses have `structuredContent` and a compact text status. Annotations distinguish
pure transformations, durable writes and potentially networked resume. Annotations
are not security controls.

The SDK is pinned to `mcp==1.30.0` and optional; core operations, scanning,
discovery, and package validation remain standard-library-only. The adapter bounds
frames before SDK parsing and suppresses SDK logs that might echo private values.
It applies a 30-second response deadline. MCP cancellation can suppress the
response while a thread continues. Inspect persisted status for a submitted run;
never infer no remote effects from a timeout. Pure direct calls have no checkpoint
and remain safely resubmittable. Durable controlled calls use the existing worker
approval boundary. No external termination or rollback is claimed.

## Standalone distribution

From the reviewed Git checkout, export to a **new** operator-selected directory:

```bash
python3 -m cops.operations.bundle --output ./dist-headless
```

The bundle contains the COPS Python runtime, schemas, SOC package and its locked
Sentinel dependency, license notices, and a SHA-256 inventory. It does not contain
an interpreter or the optional SDK. Only Git-indexed files in the selected runtime
and portable SOC inventory are eligible; untracked local evidence is excluded.
Move it to an approved location, then invoke
`python3 /approved/bundle/cops_headless.py tools list --json` from any directory.
For MCP use the same absolute launcher with argument `mcp` and an interpreter
with the optional dependency installed. CLI invocations work without site packages.

Protect the installation against modification. Hashes establish consistency, not
publisher authenticity or a sandbox. Local tools run with the launcher's OS rights.
The bundle exporter is an operator command and is never exposed as an agent tool.
Individual plugin installation does **not** automatically install this shared
runtime. Package `org.cops/operations.json` files declare that prerequisite.

## Completeness and validation

`catalog/operations.json`, `catalog/features.json` and each package's
`org.cops/operations.json` map operations, skills, numbered workflow steps and
statically declared public CLI entrypoints to source digests and support states.
Unresolved dynamic declarations remain explicit. `cops.features.list` supports
package filtering and bounded pagination; `.info` looks up one inventory ID.
Only reviewed handlers are `implemented`. Skills are harness-delegated, while
unmapped prose/CLI steps remain `unsupported`; file presence does not prove a
typed operation exists. The status vocabulary also supports prerequisite-blocked
features without treating installation readiness as an implementation claim.

Packages without typed mappings still say `not_mapped`; mapped packages say
`pilot_mapped` and retain `package_feature_complete: false`. The source inventory
is not a complete product-requirements denominator and does not change existing
diagnostic `ready` states. Unsupported typed steps do not prohibit ad hoc exploration.
Host-installation, synthetic-laboratory and live-provider validation stay separate.

After intentional declaration changes:

```bash
python3 scripts/check_headless_operations.py --generate
make check-headless PYTHON=.venv/bin/python
make check PYTHON=.venv/bin/python
```

The dedicated headless gate requires the optional SDK and tests real stdio
client/server exchange. The portable baseline skips SDK tests if it is absent;
such a skip is not MCP conformance evidence. Other tests exercise all assessment
fixture outcomes, SOC handoff/import/resubmission, malicious arguments, missing
dependencies, cooperative cancellation, informal escalation and standalone export.

# Authenticated remote worker lifecycle

Extend execution-v1 without weakening its exact-plan, one-use authority boundary.
No remote MCP listener, provider provisioning or approval issuer is introduced.

## Admission and storage

- Before invoking a worker (including scratch preparation), durably bind the SSH
  execution UUID to the authorization ID, plan/engagement/worker, exact execution
  payload digest and provisioned relay principal. Repeated identical completed
  requests return the recorded result; no other repeat can execute again.
- Use an owner-only no-follow remote journal beside the existing cleanup journal.
  It indexes the authorization-ID-based cleanup records rather than duplicating
  the side-effect ledger. Keep a persistent store identity, supervisor incarnation
  and monotonic per-run revision. Retain interrupted records and admission tombstones;
  capacity exhaustion blocks new work rather than deleting anti-replay history.
- One exclusive supervisor lease precedes cleanup recovery/admission. Restart marks
  unfinished admissions interrupted; expiry, absence and not-found never establish
  that no provider effect occurred. Terminal results persist before delivery.

## Status and cancellation

- Add exact-schema status/cancel queries over the existing authenticated SSH relay.
  Queries select a recorded execution by its full binding; they accept no PID,
  executable, destination, path, ActionPlan, result override or signing material.
- A separate bounded control process serves a sibling protected Unix socket. The
  execution supervisor retains its pinned PID and single execution lane. Do not add
  Python threads around the subprocess pre-execution resource-limit path.
- Cancellation persists intent. The execution-owned process loop polls that intent,
  terminates/reaps its own process group and suppresses captured output. Stop later
  steps and perform only existing ownership/plan-authorized cleanup. No caller can
  signal a supplied PID. Non-idempotent interrupted effects remain uncertain.
- A cancel query for an absent exact binding persists a `cancelled` tombstone with
  its full binding and principal, `dispatch_started=false` and cancellation intent.
  Tombstone insertion and admission serialize in the same IMMEDIATE transaction;
  whichever wins, cancellation accepted before begin prevents dispatch. Matching
  repeats are idempotent; mismatched binding/principal cannot mutate the row.
  Tombstones reserve authorization IDs and count toward the 256-row journal cap.
  At capacity cancellation fails closed, without acknowledging persisted intent.
  Status-only not-found observations never insert a row.
- Control responses are supervisor-attested under a separate schema/domain, binding
  the complete query, fresh nonce, observation, store identity, incarnation and
  revision. Existing execution attestation remains unchanged. Same relay UID/GID is
  one control principal, not multi-tenant isolation or proof of a human identity.
- Missing/unavailable observations remain unknown. Fresh terminal worker results
  still require the existing result/approval/plan binding checks. Cleanup and process
  outcome remain distinct from verification of external provider effects.

## Headless reconciliation

- `cops.run.reconcile` accepts only the local run ID and obtains authenticated remote
  status itself; it never executes work or consumes approval. `cops.run.cancel`
  forwards intent for admitted controlled runs and preserves verified completion.
- Only authenticated matching terminal observations may resolve local uncertainty.
  Deny stale revisions, changed stores, substituted worker/plan/auth IDs and invalid
  receipts. Not-found, running, interrupted and transport failure cannot clear it.
- A cancellation tombstone proves cancellation only within its journal. Changed-store
  evidence preserves uncertainty, including after an earlier tombstone; it cannot
  establish cancellation of historical effects in a missing/replaced journal.
  A run with persisted cancellation intent is never retried.
- Resume may retry after a fresh matching `not_found` only with the original run,
  plan, worker, deployment and authorization binding, through the trusted SSH
  dispatcher whose worker atomically consumes one-use authority before provider
  effects. It cannot replace authorization or interpret absence as success. A
  consumed/unknown authorization or changed/stale/invalid observation remains
  uncertain. Replacing the remote journal does not restore execution authority.
- Control-only services have no worker and cannot execute, including after another
  service for the same endpoint has been created. Rebound test supervisors receive
  an explicit worker; no process-global worker registry is permitted.
- Persist observation provenance and errors without leaking private data. Preserve
  completed evidence when reconciliation races original response delivery. No
  free-text or peer response can close a controlled run.

## Acceptance

Behavioral tests cover lost replies, duplicate admission, restart, cancellation while
an actual process is running, descendant termination, cleanup reporting, replayed or
tampered observations and local reconciliation without redispatch. Add a Linux
kernel-peer control acceptance gate; unavailable Linux/role-separated live worker
and provider qualification remain blocked, never implied by portable fixtures.
Run focused protocol/process/headless tests and repository-owned `make check`.

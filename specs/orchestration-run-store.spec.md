# Persistent orchestration run store (#383)

## Scope and authority

`cops.orchestration_store.RunStore` records local run handoffs. It does not execute a
plan, grant an approval, route an agent, or change the retirement decision in ADR
0002. Callers supply a trusted private state root, a physical checkout directory,
and a SHA-256 snapshot identity covering the checkout content they intend to
resume. The store verifies the checkout directory identity and snapshot on every
operation. A caller must independently authorize any future execution.

## API and public contracts

`RunStore(state_root, checkout_dir, snapshot_sha256)` accepts absolute, symlink-free
POSIX directories. `create_run(plan_sha256)` creates an unpredictable 32-character
lowercase hexadecimal `run_id` at version 0. `append_transition(run_id,
expected_version, handoff, evidence)` records one handoff and one evidence reference,
then advances the version by one. `read_run(run_id)` returns one coherent snapshot.
All three methods return the closed `cops.orchestration-run/v1` document. Run IDs
are validated before use as path components.

The handoff is exactly `{handoff_id, from_actor, to_actor}` with opaque, bounded
identifiers. Actors are labels, not principals or grants. The evidence argument
is exact UTF-8 JSON **bytes** containing an object. The store hashes these exact
bytes with SHA-256, deduplicates equal evidence within a run, and verifies the
bytes on read. The public evidence entry contains the original JSON text so a
caller can recover the original bytes with UTF-8 encoding. History records
`version`, `handoff_id`, `evidence_sha256`, and the local persistence status
`recorded`. A stale version or duplicate handoff is a conflict; no rows from
that attempt survive. Following an uncertain client outcome, read history and
decide whether to retry from its observed version.

`run_response(run)` and `error_response(error)` build the closed
`cops.mcp-response/v1` application payload. The `ok` and `error` branches are
exclusive. This contract does not implement an MCP transport.

## Storage and limits

Storage is `<state-root>/<checkout-key>/<run-id>/run.sqlite3`; the checkout key
is a SHA-256 of the physical checkout path. Raw paths and device/inode values
are private binding metadata, omitted from public documents and errors. Private
directories are 0700 and the database and rollback journal are 0600, regular,
single-link files owned by the effective user. POSIX descriptor-relative,
no-follow traversal checks the path and its identity before and after SQLite
opens. The trust boundary assumes an honest same-user host and a local filesystem
with working SQLite locking; same-user hostile races cannot be fully prevented
by Python's path-based SQLite binding.

SQLite uses schema version 1, `trusted_schema=OFF`, foreign keys, DELETE rollback
journals, FULL sync, and finite lock waits. Creation and append use `BEGIN
IMMEDIATE`; reads use a transaction for a coherent multipart snapshot. A read
may open the database read-write to permit SQLite to recover a valid crash
journal before switching to query-only mode. Incompatible schema versions,
inconsistent rows, invalid evidence hashes, or unsafe storage fail closed.

At most 1,024 transitions and distinct evidence values are retained per run.
Each evidence value is at most 65,536 bytes, with at most 16 nested levels and
4,096 total JSON container members/items. Duplicate object keys, non-finite
numbers, malformed JSON, and invalid UTF-8 are rejected. These bounds apply
before persistence and on read.

## Acceptance

The executable feature covers restart persistence, two-writer compare-and-swap,
interrupted transaction rollback, and checkout/snapshot drift. Unit cases cover
source schemas; invalid IDs and payloads; unsafe paths,
permissions and links; corruption and incompatible versions; and effective
SQLite controls. A separate isolated wheel check verifies installed API and
schema contents. Synthetic evidence proves local consistency, not source
authenticity or execution authority. Platform qualification is reported
separately for each host.

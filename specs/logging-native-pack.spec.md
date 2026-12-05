# Offline logging and patch native launchers

The native pack adds three independent installed launchers. Each must run from an
unrelated working directory using only copied assets, support `--help` and `demo`,
and accept explicit user-owned local input. The installer consumes plain dictionary
descriptors from `cops.pack_logging.SPECS`; central discovery integration is separate.

- `cve-reachability` reuses the canonical unresolved-report scaffold, evidence
  fingerprint and structure/integrity checker. It never derives reachability,
  verifies an advisory or executes a reproduction. A changed evidence file fails.
- `logging-recommendations` reads a bounded regular JSON context file and produces
  a deterministic, environment-aware recommendation draft. Known web/cloud
  indicators select additional guidance; source paths, secrets and unknown strings
  are not reflected. Partial or absent coverage stays partial or unknown. Reports
  require analyst mapping, privacy/retention review and measured cost validation.
  Invalid, duplicate-key, non-finite, oversized, linked and nonregular input fails.
  Both the demo and explicit context reads reject a final-component link on
  Linux, macOS and Windows. Windows checks the opened handle for a disk file
  and rejects reparse points before reading any bytes.
  Optional report output is created exclusively, with owner-only permissions on
  POSIX and the destination directory's inherited access controls on Windows.
- `patch-review` reuses the canonical bounded static Git review and synthetic
  playback. It pins revisions and never executes reviewed code, Git hooks, filters
  or external diffs. Candidates and analyst assertions retain the evaluator's
  limited confidence. No-candidate output does not establish safety.

The logging draft includes the five canonical template sections and actionable
events, redaction, implementation steps, validation, acceptance and rollback
guidance. It does not claim an implemented configuration, audit finding, complete
technology support, provider compatibility or validated SIEM integration.

No network, credentials, exploit reproduction or remediation is introduced.
The launcher copies data into local report files and reads local context/Git data;
it adds no service, credential store or deployment trust boundary. Its new JSON
reader and exclusive writer are covered by focused boundary checks. Existing
canonical evaluators and their limitations remain unchanged.

Executable acceptance is in `features/logging_native_pack.feature`, bound by
`tests/test_pack_logging.py`. Only these inspected offline checks are authorized
for this work; broad repository checks enter unrelated active laboratory paths.

# Verification

## Scope and prerequisites

Python 3.14 or later; supplied synthetic JSON artifacts. No credentials or network
are required for offline inspection. History evidence must be supplied already redacted; this package does not collect
Git objects. Unsupported formats remain explicit limitations.

## Baseline checks

Run each repository command independently:

```console
python3 -m cops info secrets-remediation-workbench
python3 -m cops demo secrets-remediation-workbench
python3 -m cops check secrets-remediation-workbench
```

## End-to-end exercise

Review the baseline demo output and compare all four fixture states.
For an exported package run `python3 scripts/validate_package.py`.
Then run `python3 scripts/report.py` with the explicit identifiers shown in the
[walkthrough](offline-assessment.md) and validate its JSON output.

For history evidence, supply caller-redacted JSON artifacts containing opaque
fingerprints, paths, commit identifiers and source provenance. Inspect them with
`scripts/assess.py` and retain unknown rotation and revocation status. No Git
collector, authentication probe or revocation adapter is registered.

## Acceptance criteria

Vulnerable evidence yields the pinned finding codes; corrected and benign evidence
clear those codes. Insufficient evidence retains unknown or limited coverage.
Hashes bind supplied evidence; no credential values appear in output.
The native report uses schema `cops.assessment-report/v1`, provenance `imported`,
and coverage status `partial` or `not_assessed`.

## Failure and recovery

Reject invalid types or oversized input; correct the supplied envelope and retry.
Read-only inspection leaves originals unchanged. Never infer success from a skipped check.

## Host exercise

Install an exported package on each advertised host and execute its demo. Host discovery and command execution require separate recorded evidence.
The laboratory and live execution engine is retired; no promotion path is supported.

## Record and promote

Record revision, input hashes, command, exit status, findings and limitations.
Only promote the exact readiness dimension established by that evidence.

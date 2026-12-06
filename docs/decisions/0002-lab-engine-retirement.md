# 0002. Retire the lab engine in stages

**Status** Accepted by the maintainer on December 4, 2026. This decision approves the staged retirement plan. The baseline for this inventory is `9193b9fd`.

## Decision

Archive the source and provenance of the lab engine, withdraw its advertised execution surfaces, then remove its runtime from the default distribution once independent offline acceptance passes. The project will keep reading historical records and producing local reports. The maintainer will approve the archive contents, retention owner, cutover and eventual removal separately.

## Dependencies to resolve before removal

| Source at the baseline | Required disposition |
| --- | --- |
| `cops/cli.py`, `cops/expansion_cli.py` | Inventory registered commands, aliases, diagnostics and exit codes. Remove retired entries from discovery. Give old automation a clear unavailable result without starting a worker. |
| `cops/assessment_budget.py`, `cops/reports/exporters.py` | Move the filesystem identity checks and stream redactor into a shared, tested location. Retain path protections and redaction for offline consumers. |
| `cops/diagnostics/system.py` | Move the version comparison and tested-matrix data needed by ordinary diagnostics. Verify offline diagnostics on a clean installation. |
| `cops/workflows/runtime.py`, `cops/provider_live.py` | Identify users of approval consumption and gateway dispatch. Preserve approval and replay checks for remaining workflows. Require a separate owner decision for each provider dependency. |
| `cops/reporting/retest_execution.py` | Separate verification of stored receipts from producing new ones. Preserve old record versions, trust decisions and provenance fields. Unknown or unverifiable evidence must remain visibly unverified. |
| `cops/discovery/`, `cops/execution/`, `cops/laboratory/`, `cops/web_api/`, worker entry points | Inventory release artifacts, package prerequisites, host manifests, service registrations, CI jobs, fixtures and supported import paths before removing their last references. |
| `.agents/skills/`, `.claude/skills/`, `tests/test_specialist_handoff.py` | Fourteen product skill names also appear in the contributor adapters. Historical handoffs refer to repository skill paths and digests. Inventory those references, verify how readers display retired skills and withdraw the mirrored entries during cutover. |
| `pyproject.toml`, `catalog/schemas/`, plugin packages | The laboratory and crypto extras both depend on cryptography. Check each retained consumer separately. Freeze historical schema identifiers, versions and digests, including copies shipped in old releases. |

## Archive and cutover sequence

1. **Record the baseline.** A maintainer selects the final release and immutable commit. Record artifact digests, public interface inventory, third-party licenses and notices, and the mapping from retired packages to retained offline functions. Flag published package consumers and identify who owns any deployed service.
2. **Prepare a restricted archive.** Export reviewed, tracked source plus an archive manifest and checksums. Review for credentials, signing material, operator configuration, target data and case evidence before transfer. Give operational records their existing access and retention controls. Have a second reviewer restore the source into an isolated directory, verify the manifest and read an old sanitized fixture without starting services.
3. **Drain existing installations.** Service owners opt into a maintenance window, stop accepting new work, reconcile outstanding jobs and verify cleanup with the relevant operators. Preserve cancellation, cleanup and verification authority until all outstanding jobs and receipts have been accounted for. Stop the cutover if any installation has an unknown owner or an unresolved job.
4. **Migrate offline dependencies.** Extract only the shared pieces in the table, test their existing behavior, then remove lab imports from retained entry points. Keep historical fixture readers and schema versions available. Inventory generated artifacts as well as source before taking out registrations.
5. **Retire and verify.** In a separate reviewed change, withdraw retired entry points, update support and installation documentation, then remove implementation and packaging after the checks below pass. The maintainer records the reviewed archive location, checksum, cutover date and replacement interfaces. Recheck a fresh source checkout and installed distribution.

## Acceptance and rollback

- From an empty installation directory outside the repository, run CLI help, offline diagnostics, a bundled detection review and an offline report export. Check exit codes and expected output with no credentials, network or Linux sandbox tools. Exercise the built distribution on each platform for which support is claimed.
- Read historical sanitized reports and receipts using matching and mismatched fixtures. Verify source identity, redaction and rejection of invalid evidence. Exercise the existing report-export and offline-research regression cases with the old and new readers.
- Verify that installed host tools, manifests, generated bundles and CLI help agree on available operations. A legacy execution request must return a clear failure with no dispatch, pending job or state mutation.
- If archive verification, draining, clean installation or offline acceptance fails, stop removal and keep the last reviewed release available. Restore readers or packaging from the recorded revision in a reviewed fix. Re-enabling live execution would require a separate operational decision.

## Archive custody and removal review

On December 5, 2026, the maintainer confirmed that there are no deployed
installations, active jobs or pending cleanup. The repository maintainer is the
custodian of the private local backup and will keep it until they explicitly
authorize deletion. The backup is indexed by the full source commit. The private
restore receipt is stored alongside it.

| Restored item | Verified identity |
| --- | --- |
| Source commit | `9193b9fddc0202e7a1e6832c5ec232c88bddec1e` |
| Git root tree | `84d68618ad1e9c3504b87de2285083b88ab42b51` |
| Pinned source archive (SHA-256) | `401cd3cf1ed35caf01b0d8424ecf57d80fbe14e697896b4c1a2ad56aad6c2432` |
| Review archive (SHA-256) | `45047e179a08b3f166283f1754d5a9a0161ab043c09423db008d556894769c2c` |

An independent restore from the final local copy passed strict Git integrity
checking and matched 2,815 objects, 3,741 tree entries and all 11 reviewed files.
The restore verified source integrity offline. It did not exercise historical
record readers. Those readers and the installed pack have separate regression
checks on the removal change.

The maintainer authorized the separate removal PR after the restore. Cutover
takes effect when the change ships. Use the [offline pack](../skill-installation.md)
for supported local operations. For source recovery, the custodian can restore
the pinned archive and compare its tree and both digests with the values above.

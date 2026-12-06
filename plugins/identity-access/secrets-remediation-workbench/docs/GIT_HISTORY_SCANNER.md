# Supplied Git history evidence

The Git history collector and registered acquisition adapters are retired. The
workbench inspects caller-supplied, redacted local artifacts only. It does not
invoke Git, enumerate repositories, authenticate, or revoke credentials.

Use the [offline walkthrough](offline-assessment.md) to inspect a supplied JSON
evidence envelope with `scripts/assess.py`. Preserve source provenance, opaque
fingerprints, safe paths and commit identifiers without credential values. Treat
missing or incomplete history as limited coverage. A local artifact cannot prove
provider-side validity, rotation or revocation; retain those states as unknown
unless separately supplied evidence supports them.

The historical schema identifier `cops.git-history-scan/v1` may appear in saved
artifacts. Reading that identifier does not reinstate the retired collector or
establish the completeness or authenticity of a submitted scan.

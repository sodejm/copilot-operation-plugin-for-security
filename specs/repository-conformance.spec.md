# Specification: COPS repository conformance

## Scope

Adopt Portable Agent Repository Kit (PARK) revision
`bfc41923fb497b495e95dc7dee644313b51b368b` as a configured project foundation.
Use **COPS (Copilot Operations Plugins for Security)** for the repository and
**COPS Security Logging Advisor** for the existing plugin's display name.
Keep the `security-logging-advisor` package, command, agent and marketplace IDs
stable. Preserve the existing project license and scanner behavior.
Position COPS as a security-specialized project for cybersecurity plugins, agents,
and skills; distinguish included capabilities from potential future add-ons.

## Requirements

- Root `AGENTS.md` owns contributor instructions; vendor adapters point to it.
- Canonical contributor skills live in `.agents/skills/`; generated Claude copies
  must match. Distributed product skills remain inside their plugin packages.
- Additional Claude skill directories carrying Squad's generated-file marker
  belong to Squad and are preserved by adapter synchronization. This exception
  never applies to canonical skill names. Unrecognized extra entries fail the
  drift check; synchronization refuses to delete them. Squad content validation
  remains the responsibility of Squad's tooling.
- `make check` validates the repository contract, Markdown links, Python syntax,
  adapter drift, plugin package, plugin unit tests, pytest scenarios, and bundled
  skill tests. Failures must produce a nonzero exit status.
- Before any aggregate checks, both `make check` and its Python entry point
  verify Python 3.14 or newer plus importable test dependencies and compatible
  installed versions from `requirements.txt`. Verification is offline and never
  installs packages. Missing or incompatible prerequisites stop the gate early
  with a virtual-environment setup and installation command.
- `make check-prerequisites` runs verification alone. Make's `PYTHON` override
  selects the same interpreter for verification and validation; an active virtual
  environment or an explicitly prepared interpreter is accepted, including CI.
- Test requirements use distribution names with optional numeric `>=` minimum
  versions. Unsupported declarations or non-stable installed versions fail
  explicitly rather than being silently ignored. CI installs from this same file;
  dependency installation and offline wheel preparation remain explicit steps.
- The SOC package check permits an entirely absent Sentinel snapshot for local
  development and reports that limitation. Its separate default release gate
  requires verified vendored content; repository CI does not establish release
  readiness or qualify Sentinel hunts.
- Contract checks include repository sources and newly added files, exclude
  Git-ignored local artifacts, and do not follow symlinks outside the checkout.
- The tracked CycloneDX inventory represents the resolved Python runtime,
  including the published extras and transitive Python packages. The local
  aggregate gate rejects a missing or stale BOM. Pull request CI also rejects
  a stale lock and requires the named SBOM job in aggregate validation.
- Documentation describes actual local commands and distinguishes static checks
  from host integration or publishing evidence.
- Imported PARK material retains its Apache license and recorded provenance.

## Verification

The scenarios in [repository_conformance.feature](features/repository_conformance.feature)
cover source enumeration and portable model guidance. Their executable steps live
in `tests/step_defs/test_repository_conformance.py`. Existing scanner and package
scenarios remain part of the aggregate gate. Adapter drift is checked by
`make check-agent-adapters`; repository link and skill checks run in
`make validate-contract`. Host installation and publication are separate checks.

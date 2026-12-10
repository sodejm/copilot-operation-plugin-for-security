# Contributing

Thank you for improving this project.

For offline API imports, preserve source hashes, malformed-input rejection and
report redaction. Run `python -m pytest tests/test_web_api_import_safety.py`
and `python scripts/sync_web_api_runtime.py --check` after changes.

1. Read `AGENTS.md`, whether contributing manually or with an AI assistant.
2. Link the issue or repository-local ticket described in `AGENTS.md`. After each verified checkpoint commit, record its SHA, checks, and remaining work there.
3. Work on a short-lived branch; do not mix unrelated changes.
4. Set up local push protections with `make setup-hooks`.
5. Add behavior-first tests and update relevant documentation for the issue being worked.
6. Run `make check` and `make check-issue-coverage`.
7. Open a pull request using the supplied template and include exact evidence.

Never include secrets, personal data, proprietary prompts, or confidential logs.
AI assistance does not change contributor responsibility: review all generated
content and ensure licensing, correctness, security, and attribution are sound.

## Plugin verification and maturity

Every catalog package must include `docs/VERIFICATION.md`, linked from its README
and the [verification index](docs/plugin-verification.md). Keep its end-to-end
exercise, acceptance criteria, negative cases, cleanup, and host installation steps
current when changing behavior, dependencies, adapters, or workflow instructions.

Follow the shared maturity gates and [record template](docs/templates/PLUGIN_VERIFICATION_RECORD.md).
A demo pass is one step in qualification. After independent review, update the
manifest's maturity and all public labels together; retain the tested revision,
scope, limitations, and evidence links. Support flags and capability modes have
their own evidence requirements.

## Evidence connector contributions

Use the [Shared Evidence SDK guide](docs/EVIDENCE_SDK.md#add-a-connector) and
[specification](specs/shared-evidence-sdk.spec.md) when adding acquisition tooling.
Reuse the bounded runner and checkpoint contract, project only reviewed fields,
and test interruption/resume and failure behavior with synthetic fixtures. A new
adapter needs explicit permission and scope documentation; offline tests do not
establish live service support. Portable packages must declare and distribute a
compatible dependency before importing the root SDK.

## Prepare the test environment

Contributor checks require Python 3.14 or newer. From the repository root, create
a virtual environment and explicitly install the test dependencies:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
make check-prerequisites
make check
make setup-hooks
```

`make setup-hooks` installs a local Git pre-push hook (`.git/hooks/pre-push`) that
blocks accidental direct pushes to `main`, prevents secret exposure, and ensures
that documentation and test cases have been updated for the issue being worked.
You can run the issue coverage check on demand with `make check-issue-coverage`.
If an administrative or typo change requires an exemption, include
`[skip-docs: <rationale>]` or `[skip-tests: <rationale>]` in the commit message.


On Windows, activate `.venv\Scripts\Activate.ps1` in PowerShell. If Make is not
available, run `python scripts/agent/check_prerequisites.py` for verification alone
or `python scripts/agent/check.py` for the full gate.

Make defaults to `python3` on the active PATH. To select an interpreter explicitly,
use `make check PYTHON=.venv/bin/python` (or `make check-prerequisites` with the same
override). The preflight reports its executable and whether it is in a virtual
environment. A prepared interpreter outside a virtual environment is also
accepted, as in CI. Every Make target uses the selected interpreter.

Both full-gate entry points stop before repository checks when Python is too old,
a dependency is missing or cannot be imported, or an installed version is
incompatible. Verification is offline, never runs pip, and never installs or
upgrades packages. Installation is a separate command under your control.

Report conformance is mandatory in `make check`. The official SARIF 2.1.0 schema
is bundled unchanged and verified by SHA-256; the declared `jsonschema` dependency
validates exports offline. No external schema path is needed. See the
[report export guide](docs/REPORT_EXPORTS.md) for the focused check.

`requirements.txt` is the canonical declaration for local setup and all CI test
jobs. Each non-comment line contains a distribution name with an optional numeric
`>=` minimum version and an optional exclusive `<` upper bound after the minimum.
The verifier checks stable numeric releases, including post
releases, and imports the name with hyphens replaced by underscores. Unsupported
declaration syntax, duplicate names, and prerelease or development versions fail
explicitly. Extend the verifier and its tests before introducing other requirement
formats or dependencies with different import names. The pytest upper bound
retains the existing tested pytest range; pytest-bdd 9.0.1 fixes the fixture
compatibility issue present in 9.0.0. These constraints
are not a lockfile. CI runs the full repository gate on Ubuntu with Python 3.14
and focused portability checks on Linux, macOS, and Windows with Python 3.14.

## Python runtime SBOM

[sbom.cdx.json](sbom.cdx.json) is the CycloneDX 1.6 inventory for the COPS Python
package. It records resolved packages and dependency edges across the supported
Python environments, including the published `crypto` and `evtx` extras and
their transitive dependencies. A component marked `optional` is only reachable
through an extra. The `cops:dependency:condition` properties record the extra or
environment marker for each conditional edge.

When `pyproject.toml` changes or you update the Python runtime resolution, use
Python 3.14 and uv 0.13.13 to refresh the lock and inventory:

```sh
uv lock --no-config
python tools/generate_sbom.py
uv lock --check --offline --no-config
python tools/generate_sbom.py --check
```

Commit the updated inputs and SBOM together. `make check` verifies the tracked
inventory. The **CycloneDX SBOM freshness** pull request check also verifies the
lock against the manifest offline. The inventory covers the package resolution.
Contributor and workflow tooling, host commands, vendored content, and native
libraries embedded in upstream wheels are outside this scope.

## Offline setup

On a connected machine with the same operating system, architecture, and Python
version as the offline machine, prepare dependencies from the same declaration:

```bash
python -m pip download --dest wheelhouse -r requirements.txt
```

Transfer `wheelhouse` and the matching `requirements.txt` to the offline machine.
After creating and activating its virtual environment, install from local files:

```bash
python -m pip install --no-index --find-links wheelhouse -r requirements.txt
make check-prerequisites
make check
```

The download includes transitive dependencies. Prepare the artifacts before
disconnecting; the verification gate does not fetch missing dependencies.

## Troubleshooting prerequisites

- **Missing or incompatible dependency:** activate the intended environment and
  run `python -m pip install -r requirements.txt`, or use the offline command above.
- **Unexpected interpreter:** compare the executable printed by the preflight
  with your environment, then select it with Make's `PYTHON` override. The direct
  Python entry point uses the interpreter that launches it.
- **Unsupported Python:** recreate the environment with Python 3.14 or newer.
- **Import failure:** recreate the environment and reinstall from the declaration;
  installed metadata alone does not prove a usable dependency.
- **Invalid requirement declaration:** correct `requirements.txt` or extend the
  supported declaration format and regression tests together.

CI installs `requirements.txt` explicitly before verifying prerequisites and
running tests. A passing local gate does not establish hosted CI status.

## Plugin run economics

Use the [plugin-run-cost contributor skill](.agents/skills/plugin-run-cost/SKILL.md)
for local execution accounting and input-based forecasts. It reuses session audit
request normalization. Keep private ledgers outside Git, and keep development costs
separate from plugin executions. Synthetic examples are not production benchmarks.

## Offline pack acceptance

Exercise the installed Codex and OpenCode skill layouts from an empty working
directory. Each of the 38 workflows must print its help and complete its bundled
sample. Verify that saved evidence can be read, ordinary diagnostics complete,
and a retired worker command exits before it creates state. See the
[offline pack guide](docs/skill-installation.md) for the client commands and
the [retirement decision](docs/decisions/0002-lab-engine-retirement.md) for
archive provenance.

For import changes, run the applicable EVTX and forensic reader tests under
`tests/`. Cover malformed or incomplete input, source identity, path confinement
and redaction. Follow the [report export guide](docs/REPORT_EXPORTS.md) when
changing exported evidence.

### Hosted secret scanner exceptions

The hosted GitLeaks gate retains all built-in rules through `.gitleaks.toml`.
Exceptions require both the exact reviewed source match and its repository path:
the signer type annotation, the synthetic replay Basic credential, and the
historical Python PEM generator expression. The latter can make GitLeaks consume
source through the next public-key marker; the exception rejects intervening PEM
headers. These exceptions do not allowlist files or commits. A supplemental PEM-body rule
also detects actual keys independently: the built-in rule can overrun malformed
fixtures and miss a neighboring key before any repository exception is applied.

Before changing an exception, reproduce the finding with the hosted GitLeaks
version and scan the full delivery history. Verify that a newly generated disposable
private key in the same file, a key embedded in the overrun region, a different
credential in each affected file, and the same fixture in another file still fail
the gate. Never commit or print generated private key canaries.

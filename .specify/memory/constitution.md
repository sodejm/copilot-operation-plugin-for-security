# COPS project constitution

The [root contributor contract](../../AGENTS.md) owns instruction precedence and
authorization. This document records COPS product constraints.

## Specification-driven development

Update the relevant `specs/` before changing behavior. Keep behavior requirements
and executable Gherkin scenarios in `specs/features/` aligned. Documentation and
configuration changes use focused checks. Do not mark acceptance criteria complete
without a matching scenario and current passing evidence; the existing package
validator alone does not prove scenario coverage. Keep
[project context](../project-context.md) current after architectural changes.
Use Conventional Commits when a commit is authorized. An explicit implementation
request authorizes in-scope local changes; hosted transitions follow root policy.

## Licensing and quality

Preserve the project [LICENSE](../../LICENSE) and imported
[third-party notices](../../THIRD_PARTY_NOTICES.md). Do not infer additional rights
from internal or enterprise use. Scanner and plugin validation runtime code uses
Python's standard library; test dependencies are separate. Add regression tests
for behavioral changes and run `make check` before handoff.

## Post-quantum cryptography

Adopt standardized post-quantum cryptography for applicable public-key operations
under COPS control as soon as maintained implementations support the protocol,
supported environments, and interoperating parties. Use standardized mechanisms
for key establishment and digital signatures, including protocol-defined hybrid
modes where supported and appropriate. Prohibit silent downgrade. Document any
temporary classical fallback with its compatibility reason and review date.

## Dependency maintenance

Review advisories as they arrive and review all dependencies at least monthly.
Apply the latest stable updates compatible with supported environments and
validate compatibility in clean environments. Fix breaking changes in the same
update and cover the fix with regression unit tests. Run the repository checks
before merging and document deferred upgrades with an owner and review date.

## Security logging

Never commit or emit matched credentials, secret-bearing endpoints, or raw PII.
Recommendations should include redaction of authorization headers, cookies and
credentials. Security events should capture UTC timestamps, event category,
pseudonymous actor references, action, target, and outcome. Review privacy and
retention requirements before implementing recommendations. Keep local scanning
and provider-mediated agent processing explicit in documentation.

## Deterministic script offloading and token efficiency

Core data processing, evidence parsing, schema validation, and security constraint
checks must be implemented as deterministic, standard-library Python scripts.
Agents orchestrate workflows, formulate hypotheses, and guide operators, but must
not be used as brittle text parsers or calculation engines for raw data. This
preserves token context, eliminates parsing hallucinations, enforces local
credential scrubbing, and ensures all checks can be validated offline in automated
CI pipelines.

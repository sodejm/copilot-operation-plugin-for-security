# Historical engagement contract inspection

The package ID is preserved for historical references. The engagement planner,
worker orchestration, authorization issuance, laboratory workflows, and their
product instructions have been withdrawn. This package supports only inert JSON
inspection of its checked-in synthetic historical fixture.

## Usage

From the repository root:

```sh
python3 plugins/offensive-security/offensive-engagement-workbench/scripts/demo.py
python3 plugins/offensive-security/offensive-engagement-workbench/scripts/validate-package.py
```

The demo reports a SHA-256 digest, two included and two excluded target assertions,
zero network requests, and `execution_supported: false`. Repeating the inspection
must produce the same result. It does not compile plans or validate current scope,
operator authorization, target reachability, or security posture. Target and
credential reference strings are inert fixture data.

## Data flow and contracts

The retained workflow reads local inputs and produces local review evidence. No
engine dispatch or target interaction occurs.

| Artifact | Purpose | Producer | Consumer | Validation |
| --- | --- | --- | --- | --- |
| Historical engagement JSON | Interpret a sanitized legacy record | Checked-in synthetic fixture | JSON inspector | Historical schema identifier and expected counts |
| Inspection summary | Preserve digest and interpretation limits | JSON inspector | Operator review | SHA-256 repeatability and execution_supported false |

See the [playbook](docs/PLAYBOOK.md) and [verification](docs/VERIFICATION.md).

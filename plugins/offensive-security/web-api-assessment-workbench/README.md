# Web API Assessment Workbench

This package imports supplied OpenAPI, Postman, HAR and raw HTTP evidence into a
redacted local inventory. It does not send requests. The stable package and skill
IDs remain available; replay, WebSocket execution and worker laboratories are
retired.

## Usage

From the repository root:

```sh
python3 plugins/offensive-security/web-api-assessment-workbench/scripts/demo.py
python3 plugins/offensive-security/web-api-assessment-workbench/scripts/validate-package.py
```

From an exported package use `python3 scripts/demo.py` and
`python3 scripts/validate-package.py`. The demo imports four synthetic endpoint
declarations and reports `offline-inventory`, redaction, and zero network
requests. It does not establish live API behavior.

For the self-contained native instruction and input-reader interface, install
`cops-web-api-inventory-and-replay` through `cops install-skills`; run the copied
`scripts/run.py --help` and `demo` from its manifest directory. It accepts only
local evidence and has no request dispatcher.

Schemas and sanitized historical examples remain data contracts. Their presence
is not current execution support. See [playbook](docs/PLAYBOOK.md) and
[verification](docs/VERIFICATION.md).

## Data flow and contracts

The retained workflow reads local inputs and produces local review evidence. No
engine dispatch or target interaction occurs.

| Artifact | Purpose | Producer | Consumer | Validation |
| --- | --- | --- | --- | --- |
| Supplied API document | Describe declared endpoints | Local OpenAPI/Postman/HAR/raw HTTP export | Inventory importer | Bounded parser and sanitization |
| Redacted inventory | Review local declarations | Inventory importer | Operator review | Endpoint count and redaction assertions |

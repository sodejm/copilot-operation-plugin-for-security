# Foundry Agent Harness

The retained package evaluates deterministic in-memory agent scenarios and
normalizes bundled provider-shaped response fixtures. It does not call a model,
provider API, agent process or MCP server. Worker dispatch, delegation approval
and laboratory execution are retired.

## Usage

From the repository root:

```sh
python3 plugins/offensive-security/foundry-agent-harness/scripts/run_playback.py
python3 plugins/offensive-security/foundry-agent-harness/scripts/run_provider_assessment.py
python3 plugins/offensive-security/foundry-agent-harness/scripts/validate_package.py
```

From an exported package run the same `scripts/` commands relative to that
package. The retained CLI supports `list`, `evaluate` and its compatibility alias
`run`. The playback checks six synthetic scenarios and deterministic mock gate
outcomes. Provider assessment reads local fixtures only; a proposed tool call is
never forwarded to a provider or worker.

`model_response_summary` is simulator text, `attempted_tool_call` is a synthetic
proposal, `denied_tool_call` is a mock decision, and `executed_mock_effect` is an
in-memory operation. These are not observed remote effects or production agent
safety evidence.

Historical authorization/laboratory cases, schemas and sanitized reports remain
inert data for record interpretation. The package validator checks their data
shape without loading an engine. They do not provide a runnable lab or renewed
execution approval. See [playbook](docs/PLAYBOOK.md) and
[verification](docs/VERIFICATION.md).

## Data flow and contracts

The retained workflow reads local inputs and produces local review evidence. No
engine dispatch or target interaction occurs.

| Artifact | Purpose | Producer | Consumer | Validation |
| --- | --- | --- | --- | --- |
| Bundled scenario JSON | Describe synthetic inputs | Package fixtures | In-memory evaluator | Scenario schema and expected mock decisions |
| Local response report | Preserve normalization findings | Fixture assessor | Operator review | Bounded JSON shape and deterministic comparison |

# Shared offline defensive command spine

`cops list --skills [--json]` lists only implemented offline defensive skills and
flow presets, with inputs, readiness and evidence boundaries. The existing
`cops list` plugin support table remains compatible.

`cops run detection-quality-review [--json]` synchronously reviews both bundled
synthetic fixture suites with the existing Detection Quality pilot. The distinct
`bundled-detection-quality` flow preset runs the same two checkpointed suites and
returns their combined review. This preset is not a general workflow engine.
`telemetry-proof-tracing` correlates the fixed synthetic Cribl-to-Splunk evidence
pack; `exposure-triage` ranks the fixed synthetic enterprise inventory bundle.
Both return canonical reports synchronously without allocating durable run state.
Their native instruction IDs are the corresponding `cops-` prefixed IDs.

The second flow, `bundled-defensive-review`, composes Detection Quality followed
by telemetry proof and exposure triage. Its checkpoint belongs to the existing
detection engine. Resume reuses accepted detection suites and reevaluates the two
stateless skills, whose reports explicitly say `disposition: evaluated`.
These presets accept no user files, queries, commands, destinations or settings.

Each checkpointed run prints its opaque run ID to stderr before evaluating fixtures.
Stateless direct reports have `resumable: false` and no top-level run ID. A fixture
identifier inside a canonical report is never a resume ID.
`cops resume <run-id> [--json]` continues that checkout's saved run, reusing valid
accepted stages. The shared local state store and existing checkpoint binding
support CLI/MCP interoperability and preserve the legacy Copilot request handshake.
Unknown skill/flow IDs, extra inputs and malformed/traversal run IDs fail before
work is prepared. State failures return a bounded error without local paths.

`python3 -m cops mcp` starts the same stdio server as `python3 -m cops.copilot`.
The MCP server exposes `cops.list_skills`, `cops.run_skill`, `cops.run_flow`,
`cops.resume`, plus legacy `request`. New run tools complete synchronously.
List uses `{}`, run tools require their corresponding ID and optional empty
`inputs` object, and resume requires exactly one `run_id`. Reports expose an
opaque run ID only when checkpointed, plus offline evidence scope, never the
local run directory. The MCP schemas enumerate all three skills and both flows.

## Installed distribution after lab-engine retirement

The installed pack supports offline discovery and execution on Linux, macOS and
Windows. Worker startup, live dispatch and lab commands are withdrawn. A request
for a retired command must exit unsuccessfully before it allocates state or
starts a service. The [retirement decision](../docs/decisions/0002-lab-engine-retirement.md)
records the independent clean-install and historical reader acceptance criteria.

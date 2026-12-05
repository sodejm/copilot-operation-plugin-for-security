# Offline defensive skill commands

Run an implemented defensive skill directly through the CLI or local MCP server.
The three commands evaluate bundled synthetic fixtures using existing package
evaluators. Each has fixed inputs and an explicit evidence boundary.

| Direct skill ID | Matching native skill | Evaluation |
| --- | --- | --- |
| `detection-quality-review` | `cops-detection-quality-review` | Sentinel KQL and Splunk SPL reference fixture cases, missing fields and detection gaps |
| `telemetry-proof-tracing` | `cops-telemetry-proof-tracing` | Recorded synthetic marker evidence across five Cribl/Splunk pipeline stages |
| `exposure-triage` | `cops-exposure-triage` | Synthetic inventory, advisory and reachability facts with priorities and investigation items |

```sh
python3.14 -m cops list --skills
python3.14 -m cops list --skills --json
python3.14 -m cops run telemetry-proof-tracing --json
python3.14 -m cops run exposure-triage
python3.14 -m cops run detection-quality-review --json
python3.14 -m cops run bundled-detection-quality --json
python3.14 -m cops run bundled-defensive-review --json
python3.14 -m cops resume <run-id> --json
```

`list` without `--skills` retains the existing plugin support table. The skill
catalog identifies inputs, readiness, resume behavior and evidence boundaries;
it advertises only implemented direct commands. Native skills are installed
separately with `install-skills --target <client> --root <project-root>`;
`--client` is an equivalent spelling. A native skill can offer a wider local-file
workflow than this deliberately fixed direct-command catalog.

`bundled-detection-quality` evaluates both detection suites and combines their
gaps. `bundled-defensive-review` composes that detection review with telemetry
proof and exposure triage. The latter returns three independent skill reports;
their fixtures do not describe one shared incident. Both are fixed presets.

All calls complete synchronously. The two fast direct skills return
`status: "verified"`, `skill_id`, `native_skill_id`, `resumable: false`,
`disposition: "evaluated"`, `evidence_scope` and the canonical package JSON in
`report`. They create no durable run state and supply no top-level `run_id`.
The telemetry report's nested `run_id` is a synthetic evidence label, which
`resume` rejects. Its `pipeline_health` and stage counts describe supplied
records. Exposure priorities depend on the supplied fixture facts and do not
establish current exposure or advisory freshness. `verified` means the offline
evaluation completed, not that the analyzed environment is secure.

Detection runs use their existing checkpoint engine. Their result includes
`resumable: true`, an opaque `run_id`, `totals` and `suites`. Each suite reports
whether its accepted checkpoint was `evaluated` or `reused`. The detection-only
flow also has `flow_id`; the composed flow instead has `flow_id` and a `skills`
array with each skill's report. On composed resume, the existing engine reuses
accepted detection receipts, then reevaluates both stateless skills. No
additional workflow database is allocated. A fast-stage failure leaves the
composed flow's run ID available for a retry.

The CLI announces a checkpointed run ID on stderr before evaluation. Text is
the default report; `--json` emits one result object on stdout. A failed request
returns exit code 1 with a bounded error report. Parser usage errors return 2.
The existing `ask` commands remain available.

Start the offline MCP server with `python3.14 -m cops mcp`. The configured
`python3.14 -m cops.copilot` entry point serves the same tools over standard input and output.

| Tool | Arguments | Result |
| --- | --- | --- |
| `cops.list_skills` | `{}` | Runnable skills and flows with input and readiness descriptions |
| `cops.run_skill` | `{"skill_id":"telemetry-proof-tracing","inputs":{}}` | Completed canonical offline report |
| `cops.run_flow` | `{"flow_id":"bundled-defensive-review","inputs":{}}` | Completed composed review |
| `cops.resume` | `{"run_id":"<32 lowercase hex characters>"}` | Continued or replayed saved review |

Tool schemas enumerate all three skill IDs and both flow IDs. The empty `inputs`
object is optional. Unknown IDs, nonempty inputs and extra arguments fail before
preparing a run. There is no command, path, network, laboratory or arbitrary
script input. The launchers use the canonical fixture evaluators with fixed
arguments, isolated Python and stdout output. They do not run package demos that
write report directories. Legacy `request` still returns an accepted detection
ticket first and evaluates when called again with that ticket's `run_id`.

Checkpointed CLI and MCP runs share the existing checkout-scoped store under
`$XDG_STATE_HOME/cops/copilot/<checkout>/` (default `~/.local/state`). Both can
resume the other's IDs, including legacy tickets. Preserve that directory and
the checkout path to resume. The established SQLite checkpoint keeps its input
fingerprint, suite receipts and serialized evaluation claim, so interrupted or
competing resumes reuse accepted suites. This is local consistency evidence;
it is not an independently trusted audit record. JSON reports omit local paths.

Synchronous MCP results deliver a checkpointed run ID with the completed
response. If the server dies before returning, the caller may have no ticket
from that invocation. The compatible legacy handshake provides a detection
ticket before evaluation when needed. The CLI announces its ID before work.

These commands do not evaluate your own files, query native KQL/SPL engines,
contact pipelines or services, scan assets, or refresh advisories. See the
[Detection Quality pilot](detection-quality-pilot.md) for its query-engine
limitations and the [command specification](../specs/defensive-skill-commands.spec.md).

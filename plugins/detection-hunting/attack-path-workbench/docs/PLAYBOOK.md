# Attack Path Workbench playback

The manifest demo executes the illustrative workflow end to end: input validation, record intake, graph normalization, path analysis, report-set completion, deterministic rerun, Wiz query blocking, and invalid-input rejection. The package also provides offline principal-rooted identity blast-radius analysis (`analyze-blast-radius`), defensive environment indicator derivation (`derive-indicators`), and plain-language defensive invocation (`python3 -m cops attack-path`).

## Run and retain evidence

Run the registered manifest demo from the repository root:

```bash
python3 -m cops demo attack-path-workbench
```

To run plain-language defensive identity blast-radius and indicator analysis (routing to `cops-threat-hunter` without red-team Rules of Engagement gating; zero network calls):

```bash
python3 -m cops attack-path "What is the blast radius of svc-deploy@contoso.com and what indicators should we look for in Sentinel and Splunk?"
```

To run `analyze-blast-radius` directly against a local graph or Azure manifest and retain artifacts in a fresh directory:

```bash
python3 plugins/detection-hunting/attack-path-workbench/scripts/attackpath.py \
  analyze-blast-radius --identity svc-deploy@contoso.com \
  --input plugins/detection-hunting/attack-path-workbench/fixtures/illustrative/input.json \
  --output /tmp/attack-path-blast-radius-review
```

To retain its artifacts, use a path that does not exist:

```bash
python3 plugins/detection-hunting/attack-path-workbench/scripts/run_demo.py \
  --workspace /tmp/attack-path-playback-review
```

Omit `--workspace` to use an automatically removed private temporary directory.

## Artifact layout

```text
attack-path-playback-review/
├── invalid-input.json
├── playback-summary.json
├── wiz-query-intent.json
├── run-1/
│   ├── completion.json
│   ├── graph.json
│   ├── report.json
│   └── additional report-set artifacts
└── run-2/
    └── the same completed report set
```

`completion.json` lists the expected report files and their SHA-256 digests. Its presence means the full set was written and validated; the playback recomputes every listed digest.

## Semantic acceptance

A successful run verifies:

- the graph has nodes and edges;
- the report contains one supported path and one candidate path;
- quarantine and graph-exclusion records are retained;
- attack-flow rendering is marked `pending_reference_bundle`;
- every completion hash matches its file;
- the complete report is identical on rerun;
- Wiz query rendering remains `blocked_pending_docs`;
- invalid input returns status 2 and produces no completion manifest.

Review coverage, quarantine, and exclusions first. Trace every supported edge to evidence. Treat a candidate path as a hypothesis requiring the report's stated follow-up. Do not treat excluded evidence as proof that the relationship is absent.

## Failures, reruns, and cleanup

Input or output schema failures stop the CLI and omit `completion.json`, so incomplete directories cannot be mistaken for completed report sets. The demo refuses an existing workspace. Use a new directory for every retained run and compare the completion manifests and reports.

The default demo cleans its temporary workspace. Remove retained synthetic directories after review according to local evidence-retention rules.

## Vendor and production limits

The demo uses only the synthetic illustrative adapter. `wiz-query-intent.json` records why query rendering did not occur; it is not an executable query. Do not relabel the illustrative schema as vendor evidence. Passing the playback does not demonstrate live Wiz or Azure integration, full production graph coverage, exploitability, attacker activity, or business impact.

<!-- BEGIN COPS GENERATED OFFLINE ASSESSMENT LINKS -->
## Generated offline assessment

- [Machine-readable playbook](../playbooks/offline-assessment.json)
- [Runnable offline walkthrough](../walkthroughs/offline-assessment.md)
<!-- END COPS GENERATED OFFLINE ASSESSMENT LINKS -->

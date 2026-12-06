---
name: web-api-inventory-and-replay
description: Summarize supplied OpenAPI, Postman, HAR, or raw HTTP evidence as a redacted local API inventory; request replay is retired.
---

# Web API inventory

The stable skill ID is retained for compatibility. Use local supplied evidence
only. Inventory does not contact any listed server or verify its behavior.
Request replay, service probing, authorization laboratories and worker dispatch
are retired.

Install this skill with `python3 -m cops install-skills --client codex --root PROJECT`.
From the installed manifest directory run `python3 scripts/run.py --help`, then
`python3 scripts/run.py demo`. For supplied evidence, use only the input formats
and arguments shown by that installed command's help.

The repository package demonstration is:

```sh
python3 plugins/offensive-security/web-api-assessment-workbench/scripts/demo.py
```

It imports a synthetic four-endpoint OpenAPI document, checks redaction, and
reports `mode: offline-inventory` and `network_requests: 0`. This is fixture
parser evidence. An endpoint declaration or status in saved evidence does not
establish current reachability, authorization, or exploitability.

Keep raw credentials, cookies, query values and request bodies out of prompts
and reports. Review deterministic redaction before sharing a supplied capture.
Record source provenance and coverage gaps without inventing missing responses.

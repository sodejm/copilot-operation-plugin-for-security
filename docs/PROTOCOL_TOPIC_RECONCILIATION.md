# Historical protocol topic reconciliation

The [machine-readable inventory](../catalog/protocol-topics.json) preserves every Markdown topic under [`1.Scanning/IT-Ports`](https://github.com/gunyakit/command-cheatsheet/tree/4c118399602212f205c91e8f01e418e226fa320c/1.Scanning/IT-Ports) at source commit `4c118399602212f205c91e8f01e418e226fa320c`. It contains 70 unique, sorted paths. The SHA-256 of those paths joined with a newline, including the final newline, is `cec7246d3a2117680b3f550d40a0ac659a12b24597262f275ca82c5c7bf86c9e`.

This inventory records historical coverage. Current COPS does not provide protocol assessment through these collectors, tests, or source topics. For supported local file and fixture analysis, use the [offline skill installation guide](skill-installation.md).

## Historical coverage and withdrawal

Schema version 2 separates current status from `historical_coverage`. Every topic has current `technique_applicability: not_supported` and `source_tool_maintenance: not_assessed`.

| Current status | Topics | Historical evidence boundary |
| --- | ---: | --- |
| `retired_offline_model` | 62 | The archived mapping named a deterministic collector fixture and test. Those collectors and tests were removed with the engine. The references do not advertise runnable tests or current capability. |
| `environment_limit` | 8 | The archived mapping identified a gap without a matching fixture. Its original limitation remains historical data. |

The original applicability labels, collector names, service types, test references, and limitations remain verbatim inside `historical_coverage`. Its former `conditional_requires_lab` label describes the old inventory; it provides no current laboratory procedure or execution path. The canonical JSON SHA-256 of the original topics array is `36b52fa9164ff77e3e599291f7f10a6716abf98d37eccb099cbb300e057771de`.

The COPS source revision for these references is `9193b9fddc0202e7a1e6832c5ec232c88bddec1e`. The [engine retirement decision and archive custody record](decisions/0002-lab-engine-retirement.md) records its provenance and recovery boundary. Integrity tests verify the pinned source inventory, preserved historical mapping, 62 historical test references, and explicit withdrawal. They do not run archived tests or claim current protocol coverage.

## Retained limitations

The eight original gaps were ident, WHOIS, r-services, mDNS, RTSP, Echo, Finger, and generic HTTP. Five former mappings were narrower than their source titles: RPC covered port 135 rather than 593; RabbitMQ management was a simulated flag; IPsec covered an IKEv1 fixture; RabbitMQ did not represent arbitrary AMQP implementations; and IPP did not cover CUPS administration. The complete original qualifications remain in each historical row.

Former legacy-service fixtures produced synthetic canary, policy, privilege, and cleanup fields. Those fields did not record remote activity. The removed socket collector's reachability observations did not establish protocol assessment, authentication, state changes, or vulnerability validation. Neither kind of historical output proves live effects or laboratory readiness.

The [pinned research provenance](../catalog/provenance.json) also retains item `s02-008`, a historical tool reference outside these 70 topics. Retaining that citation does not offer credential testing, a laboratory workflow, a current tool recommendation, or an execution capability. Historical tool availability observations and limitations remain provenance only.

---
name: network-passive-discovery
description: Reconcile supplied passive network and cloud inventory exports with declared scope without collecting or probing targets.
---

# Passive inventory reconciliation

Read the package README and the supplied local scope/export profiles. Preserve
source digests, declared ownership, exclusions, unresolved records and provenance.
Run `python3 scripts/run_playback.py` from this package root for its synthetic
fixture, or follow `scripts/plan.py --help` for supplied local JSON inputs.

Report passive review hypotheses separately from observed evidence. Input scope
and ownership assertions remain unverified. Do not collect data from endpoints,
perform DNS or tenant API requests, dispatch a worker or execute a proposed test.
The retired discovery CLI is unavailable.

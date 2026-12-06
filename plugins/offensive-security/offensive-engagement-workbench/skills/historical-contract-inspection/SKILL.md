---
name: historical-contract-inspection
description: Inspect supplied historical engagement JSON as inert records and preserve its provenance and execution limits.
---

# Historical contract inspection

Read supplied JSON without importing archived engine modules. Record the schema
identifier, file digest, and declared scope counts. These fields are historical
assertions; they do not establish authorization, validation, or executed activity.

The package fixture inspection is `python3 scripts/demo.py` from the package root.
It emits a digest and two declared scope counts with `execution_supported: false`.
Do not compile action plans, dispatch workers, issue authorizations, or use target
identifiers as network destinations. The execution engine is retired.

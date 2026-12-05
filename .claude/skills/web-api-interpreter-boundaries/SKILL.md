---
name: web-api-interpreter-boundaries
description: Validate SQL/NoSQL injection, command injection, SSTI, XXE, deserialization, and prototype pollution with bounded canary proofs and negative controls.
---

# Web and API Injection and Interpreter Boundary Assessment

Assess interpreter boundaries (SQLi, NoSQLi, CMDi, SSTI, XXE, deserialization, prototype pollution) in versioned disposable applications using harmless canary probes and mandatory negative controls.

## Core Rules
- Require both application-observable canary proof and a clean negative control; HTTP 500 anomalies without proof are recorded as `unverified_anomaly`.
- Enforce callback destination allowlists (`allowed_callback_hosts`) and track application version and cleanup verification.

## CLI Usage
```bash
python3 -m cops web-api injection --spec probes.json --allowed-hosts api.corp.local --synthetic-routes routes.json --output inj_report.json
```

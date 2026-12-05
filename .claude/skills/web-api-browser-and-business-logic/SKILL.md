---
name: web-api-browser-and-business-logic
description: Validate XSS, CSRF, cross-origin behavior, race conditions, and multi-step business logic using controlled identities, canary transactions, and deterministic budgets.
---

# Web and API Browser and Business Workflow Assessment

Assess XSS, CSRF, CORS, race conditions, and multi-step business-logic invariants using controlled identities, canary transactions, and deterministic concurrency budgets.

## Core Rules
- Distinguish attempted/reflected input from executed application/DOM effects (`input_reflected_not_executed` vs `confirmed`).
- Enforce `ConcurrencyBudget` (`max_concurrent`, `max_transactions`, `timeout_seconds`) and reverse assessment-owned transactions or record `uncertain_cleanup`.

## CLI Usage
```bash
python3 -m cops web-api workflows --spec workflow_cases.json --allowed-hosts app.corp.local --synthetic-routes routes.json --output workflow_report.json
```

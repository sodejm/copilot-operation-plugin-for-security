---
name: web-api-backend-boundaries
description: Validate SSRF, request smuggling, host-header/cache behavior, and protocol transitions with explicit frontend/backend topology and scope-bound callbacks.
---

# Web and API Request-Routing and Backend Boundary Assessment

Assess SSRF, HTTP request smuggling, host-header/cache poisoning, and protocol transitions with explicit `FrontendBackendTopology` and strict destination allowlists.

## Core Rules
- Constrain callbacks, redirects, cache keys, and backend destinations to the approved engagement scope; deny cloud metadata (`169.254.169.254`) and unexpected backend hosts.
- Require deterministic correlation tokens and negative controls.

## CLI Usage
```bash
python3 -m cops web-api backend-boundaries --spec routing_cases.json --allowed-hosts app.corp.local --synthetic-routes routes.json --output backend_report.json
```

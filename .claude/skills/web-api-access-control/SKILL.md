---
name: web-api-access-control
description: Validate authentication and authorization boundaries (IDOR/BOLA, function auth, session handling, JWT, OAuth/OIDC, mass assignment) using controlled identities and an explicit expected-access matrix.
---

# Web and API Authentication and Authorization Assessment

Assess object-level authorization (IDOR), function-level authorization, session expiration/isolation, JWT validation, OAuth/OIDC flows, and mass assignment across multiple controlled identities.

## Core Rules
- Always evaluate against an explicit `ExpectedAccessRule` matrix.
- Differentiate `intended_shared_access` from `privilege_boundary_failure`.
- Fail closed (`incomplete`) when controlled identities or observable responses are missing; never pass unassessed cases.

## CLI Usage
```bash
python3 -m cops web-api access-control --spec auth_matrix.json --allowed-hosts api.corp.local --allowed-identities alice,bob,admin --synthetic-routes routes.json --output auth_report.json
```

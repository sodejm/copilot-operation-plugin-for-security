# COPS Web & API Assessment Workbench

Portable COPS plugin for authorized web application and API assessment (`E05`, `#66`, `#100`–`#105`).

## Capabilities

- **E05.01 (`web-api-inventory-and-replay`)**: Credential-redacted HAR, OpenAPI, GraphQL, and WebSocket inventory import plus scope-enforced, session-isolated bounded replay.
- **E05.02 (`web-api-access-control`)**: Multi-identity expected-access matrix evaluation (IDOR/BOLA, function auth, session expiration, JWT, OAuth/OIDC, mass assignment).
- **E05.03 (`web-api-interpreter-boundaries`)**: Harmless canary probes with mandatory negative controls for SQLi, NoSQLi, CMDi, SSTI, XXE, deserialization, and prototype pollution.
- **E05.04 (`web-api-file-handling`)**: Path traversal, inclusion, upload, and exposed repository checks with synthetic canaries and verified artifact cleanup.
- **E05.05 (`web-api-backend-boundaries`)**: SSRF, request smuggling, host-header/cache poisoning, and protocol transition checks with strict scope/callback bounds.
- **E05.06 (`web-api-browser-and-business-logic`)**: XSS, CSRF, CORS, race condition, and business-logic invariant checks with transaction reversal tracking.

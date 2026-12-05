---
name: web-api-inventory-and-replay
description: Import HTTP traffic and API descriptions, model endpoints/roles/sessions without exposing credentials, and execute bounded HTTP/GraphQL/WebSocket replay with identity and destination allowlists.
---

# Web and API Inventory and Bounded Replay

Import HTTP traffic (HAR), OpenAPI/Swagger specifications, GraphQL schemas, and WebSocket transcripts into a normalized, credential-redacted application inventory, and execute bounded, scope-enforced replay across HTTP, GraphQL, and WebSocket targets.

## Core Capabilities

1. **Credential-Redacted Application Inventory**:
   - Imports HAR 1.2 traffic, OpenAPI 3.x / Swagger 2.0 specs, GraphQL introspection JSON, and WebSocket logs.
   - Normalizes paths (collapsing numeric/UUID IDs) and deduplicates endpoints while preserving provenance.
   - Strips `Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, and sensitive query parameters into opaque `cred://...` references without emitting raw secrets.
   - Records malformed descriptions and unsupported protocol features (e.g., HTTP/3 QUIC, binary WebSocket frames, GraphQL subscriptions) explicitly.

2. **Bounded, Scope-Enforced Replay**:
   - Enforces `ReplayPolicy` (`allowed_hosts`, `allowed_identities`, `follow_cross_host_redirects`) and `ReplayBudget` (`max_requests`, `max_redirects`, `max_payload_bytes`, `timeout_seconds`, `max_ws_frames`).
   - Maintains isolated session/cookie jars per `role_id` so one identity's cookies never leak to another.
   - Blocks out-of-scope targets, unauthorized identities, and cross-host redirects, recording them in `blocked_attempts`.

## CLI Usage

```bash
# Import HAR or OpenAPI into a redacted inventory
python3 -m cops web-api inventory --input traffic.har --format har --app-name target-api --output inventory.json

# Execute bounded offline/synthetic or local-lab replay
python3 -m cops web-api replay --requests requests.json --allowed-hosts api.corp.local --allowed-identities alice,bob --synthetic-routes routes.json --output transcript.json
```

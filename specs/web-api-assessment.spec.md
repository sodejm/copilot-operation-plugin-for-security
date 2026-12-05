# Web Application and API Assessment Specification (E05)

## Overview

This specification defines the contracts, safety boundaries, and offline/laboratory verification requirements for **Epic E05: Web applications and APIs** (`#66`, `#100`–`#105`).

## Runtime Architecture

All E05 capabilities live in `cops.web_api` (Python 3.11+ standard library only) and integrate with:
- `cops.engagement`: Authorized engagement intake, target scope, and immutable action plans.
- `cops.execution`: `ScopeGuard`, `StreamRedactor`, `CleanupManager`, `SideEffectLedger`, and `EvidenceRecorder`.
- `cops.laboratory`: `LaboratoryHarness` for disposable vulnerable, protected, and remediated application verification.

## Core Invariants

1. **Credential Redaction:** Captured or replayed HTTP headers (`Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, `Proxy-Authorization`), query tokens, and body secrets MUST be replaced with opaque credential references (`cred://...`) or `[REDACTED]` before persisting inventories, transcripts, or findings.
2. **Scope & Identity Allowlists:** Every replay or assessment request MUST validate target host/URL, redirect hops, and callback/backend destinations against `ScopeGuard` / `ReplayPolicy` and validate `role_id` against `allowed_identities`. Out-of-scope targets, unauthorized identities, or out-of-scope redirects MUST fail closed and be recorded in `blocked_attempts`.
3. **Session Isolation:** Each `role_id` maintains an isolated session/cookie context; cookies or tokens from one identity MUST NOT leak into another identity's requests.
4. **Deterministic Budgets & Unsupported Features:** Replay and assessment loops MUST enforce explicit `max_requests`, `max_redirects`, `max_payload_bytes`, and `timeout_seconds` budgets, and MUST record `UnsupportedProtocolFeature` entries rather than silently ignoring or passing unassessed features.
5. **Proof & Negative Controls (E05.02–E05.06):** Findings require application-observable proof and negative controls (baseline or remediated verification) rather than scanner heuristics alone, and assessment-created artifacts/transactions MUST be tracked for cleanup.

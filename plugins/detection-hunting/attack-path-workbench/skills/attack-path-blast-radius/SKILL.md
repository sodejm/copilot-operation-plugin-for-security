---
name: attack-path-blast-radius
description: "Use for requests to determine the blast radius of an identity, account, service principal, or managed identity. Compute strictly defensive, evidence-linked structural reachability and choke points offline from local manifests or adapter exports."
---

# Identity Blast-Radius Analysis

Compute defensive, structural blast radius rooted at a specified principal (`id`, `userPrincipalName`, `appId`, `displayName`, or managed identity resource/principal ID) using deterministic local analysis (`attackpath.blast_radius/v1`).

## Workflow

1. Resolve the requested principal in the supplied local Azure bundle manifest (`--azure-manifest` + `--as-of`), normalized graph manifest (`--input`), or offline adapter export (`--from-adapter-export --adapter-source <wiz|azure>`).
2. Run the offline CLI:
   - Azure bundle: `python3 scripts/attackpath.py analyze-blast-radius --azure-manifest <manifest.json> --as-of <UTC> --identity <principal> --output <dir>`
   - Illustrative/normalized graph: `python3 scripts/attackpath.py analyze-blast-radius --input <manifest.json> --identity <node-id> --output <dir>`
   - Alias: `analyze-identity` is equivalent to `analyze-blast-radius`.
3. Present separate reachability classifications (`modelled_reachable`, `conditional`, `latent`, `blocked`, `unknown`) across scopes, resources, data planes, control/data permissions, and downstream identities, plus ranked `choke_points` (`owner_validation_required: true`).

## Guardrails

- Strictly defensive structural reachability only; never simulate exploitation, generate offensive payloads, or make live network calls.
- Surface Conditional Access uncertainty (`conditional_access_context.evaluated: false`) and incomplete/missing evidence explicitly.
- Preserve `pseudonymize` when requested so principal names/UPNs are masked consistently.

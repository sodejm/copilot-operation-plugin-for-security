Feature: Principal-rooted identity blast radius, defensive indicators, plain-language routing, and optional read-only adapters

  Scenario: Illustrative identity graph traces principal-rooted blast radius and choke points
    Given an illustrative canonical identity graph export rooted at "id-ci"
    When I run principal-rooted blast radius analysis for "id-ci"
    Then the blast radius report conforms to the blast-radius-v1 schema
    And reachable resources include "vm-api", "db-cust", and dependent "svc-billing" while unlinked "isolated-host" is excluded
    And conditional or hypothesis edges stay separated from observed modelled paths
    And multi-path choke points are ranked with owner validation required

  Scenario: Azure entitlement graph models transitive principal blast radius and Conditional Access uncertainty
    Given a canonical Azure entitlement manifest containing user "alice@contoso.example", group RBAC, VM managed identity, app role assignments, and PIM eligibility
    When I analyze Azure manifest blast radius for "alice@contoso.example"
    Then the blast radius report conforms to the blast-radius-v1 schema
    And modelled reachable data planes include the production Key Vault secret target
    And modelled reachable permissions include API app role assignments and directory permissions
    And PIM-eligible subscription ownership remains in latent reachability
    And Conditional Access is surfaced as context_only_not_evaluated with path uncertainty

  Scenario: Defensive potential indicators derive bounded Sentinel, Splunk, Azure, and Wiz outputs
    Given the Azure blast radius report for "alice@contoso.example"
    When I derive defensive potential indicators across Sentinel, Splunk, Azure, and Wiz
    Then the indicators document conforms to the indicators-v1 schema
    And the document carries a defensive potential-indicator disclaimer without compromise claims
    And each indicator includes bounded Sentinel KQL, bounded Splunk SPL, Azure read-only query intent, and Wiz blocked_pending_docs status
    And each indicator documents benign confounders and coverage caveats

  Scenario: Plain-language blast-radius requests route to threat-hunter without RoE gating
    When I route the plain-language request "Determine identity blast radius for alice@contoso.example and indicators to look for in Sentinel and Splunk"
    Then the routing decision selects "cops-threat-hunter" without interactive authorization gating
    When I run the plain-language attack-path workflow for identity "id-ci" against the illustrative export
    Then the workflow completes offline with defensive_only enabled and both blast radius and indicators attached
    When I run the plain-language attack-path workflow without an identity
    Then the workflow returns status "needs_clarification" instead of guessing an identity
    When I run the plain-language attack-path workflow for identity "alice@contoso.example" without local exports
    Then the workflow returns status "planned" with a bounded collection plan and zero network calls

  Scenario: Optional adapters enforce offline-safe defaults, Wiz MCP allowlists, correlation, and SSRF protection
    Given a default attack-path adapter registry with no live configuration
    Then offline_export is ready, azure is plan_only, and remote adapters are optional_unconfigured with zero network calls
    When a Wiz MCP config uses a hardcoded bearer token or requests a mutating tool
    Then the Wiz MCP adapter fails closed with raw_secret_forbidden and tool_not_allowed
    When Wiz MCP queries a loopback mock server with tenant isolation and bearer token environment indirection
    Then accepted records validate as evidence envelopes, cross-tenant records are quarantined, secrets stay redacted, and events correlate to indicators
    When Splunk HTTPS transport resolves a host to link-local metadata IP 169.254.169.254
    Then transport raises unsafe_destination before opening any socket

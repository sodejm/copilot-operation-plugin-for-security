Feature: Web Application Inventory and Bounded Request Replay
  As an authorized web security assessor
  I want to import HTTP traffic and API descriptions with credential redaction and run bounded replay
  So that endpoints, roles, and sessions are modeled safely without leaking secrets or exceeding scope

  Scenario: Importing HAR traffic redacts credentials and normalizes paths
    Given a HAR capture containing Authorization headers, cookies, and token query parameters
    When the web API importer processes the HAR capture
    Then endpoints are normalized with concrete IDs collapsed
    And raw credentials are replaced with opaque credential references

  Scenario: Handling malformed OpenAPI descriptions and unsupported features explicitly
    Given an OpenAPI specification with malformed operation entries and unresolved references
    When the web API importer processes the OpenAPI specification
    Then warnings and unsupported protocol features are recorded without failing

  Scenario: Bounded replay isolates sessions across identities and blocks out-of-scope redirects
    Given an offline synthetic web dispatcher with two identities and a cross-host redirect
    When the bounded replayer executes requests for both identities within budget
    Then each identity maintains isolated session cookies
    And the cross-host redirect is blocked and recorded in blocked_attempts

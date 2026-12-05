Feature: Shared offline defensive commands
  Operators can run an implemented skill directly and continue its saved run
  through another local interface without discovering internal plugin commands.

  Scenario: Run a defensive skill and resume it in MCP
    Given an operator has the bundled defensive fixture skill
    When the operator runs the skill using the public CLI
    And resumes its run ID using MCP
    Then the accepted detection suites are reused
    And the review identifies synthetic fixture evidence boundaries

  Scenario: Reject an unlisted execution request
    Given an operator has the bundled defensive fixture skill
    When the operator requests an unlisted skill using the public CLI
    Then the request fails without preparing any run

  Scenario: Run two different read-only fixture skills directly
    Given an operator has the bundled defensive fixture skill
    When the operator runs telemetry proof and exposure triage directly
    Then their canonical offline reports contain different evidence
    And no durable run state or resume ID is allocated

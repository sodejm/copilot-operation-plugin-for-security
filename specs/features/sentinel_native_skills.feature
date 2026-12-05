Feature: Offline Sentinel skills in the native defensive pack
  The six Sentinel workflows use canonical instructions and copied local runtime data.
  Shared validators and synthetic evaluation do not establish live service assurance.

  Scenario: Discover all six canonical Sentinel workflow facets
    Given a native defensive skill installation
    Then all six Sentinel facets contain exact canonical workflow references
    And each Sentinel facet has one discoverable skill manifest

  Scenario: Run installed Sentinel artifact commands away from the repository
    Given a native defensive skill installation
    When the Sentinel planning adaptation authoring validation and test commands run offline
    Then the rendered hunt remains unexecuted and requires human review

  Scenario: Reject unsupported Sentinel render surfaces
    Given a native defensive skill installation
    Then an unsupported surface fails without emitting a rendered artifact

  Scenario: Disclose shared Sentinel evaluator evidence
    Given a native defensive skill installation
    Then each Sentinel facet documents its runnable commands and shared evaluator limits

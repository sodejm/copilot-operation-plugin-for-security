Feature: Tool Adapter Registry and Parameter Validation

  Scenario: Assembling a valid command using a registered tool adapter
    Given the tool adapter registry is loaded
    When assembling the Git head command
    Then the assembled command line is:
      | git | rev-parse | --verify | HEAD^{commit} |

  Scenario: Rejecting command with shell injection characters
    Given the tool adapter registry is loaded
    When attempting to assemble tool "git" and action "tree" with parameter "commit" as "hello; id"
    Then an adapter injection error is raised

  Scenario: Rejecting command with path traversal
    Given the tool adapter registry is loaded
    When attempting to assemble tool "git" and action "blob" with parameter "object_id" as "../../../sensitive"
    Then an adapter injection error is raised

  Scenario: Assembling Git revision enumeration with typed parameters
    Given the tool adapter registry is loaded
    When assembling the Git revisions command with maximum count "25" and head "HEAD"
    Then the assembled command line is:
      | git | rev-list | --all | --max-count | 25 | HEAD |

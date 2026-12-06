Feature: Offline web API inventory and saved evidence
  Scenario Outline: Preserve supported API inventory formats
    Given an API definition in <format>
    When the definition is imported
    Then the inventory preserves its endpoints and authentication metadata
    And credential values are redacted

    Examples:
      | format       |
      | HAR 1.2      |
      | OpenAPI 3    |
      | Swagger 2    |
      | Postman      |
      | raw HTTP     |

  Scenario: Import input is bounded before parsing
    Given exact-limit and oversized API import sources
    When each supported format is imported offline
    Then the exact-limit source keeps its exact content digest
    And the oversized source fails without disclosing content or its path

  Scenario: Merged inventory provenance is lossless and stable
    Given repeated API sources with opaque provenance identities
    When the sources are imported in different orders
    Then every source provenance record is preserved including duplicates
    And the merged inventory identity is independent of order and timestamps

  Scenario: Provenance records are safe at every public boundary
    Given malformed path-bearing and digest provenance records
    When provenance deserialization and serialization are attempted
    Then every malformed provenance record is rejected without disclosure

  Scenario: Saved web API documents are bounded and validated before inspection
    Given exact-limit and oversized saved inventory documents
    When the saved inventories are loaded through the public document boundary
    Then the exact-limit saved inventory is accepted
    And the oversized saved inventory fails without disclosing content or its path

  Scenario: Public inventory labels cannot disclose source references
    Given inventory documents with unsafe public source labels
    When deserialization serialization and JSON inspection are attempted
    Then every unsafe public source label is rejected without disclosure

  Scenario: Authentication metadata is credential-free at every public boundary
    Given inventory documents and objects with unsafe authentication metadata
    When authentication deserialization serialization and JSON inspection are attempted
    Then every unsafe authentication mechanism is rejected without disclosure
    And declaration-only and digest authentication identities round trip

  Scenario: HAR standard authorization survives inventory merge and round trip
    Given separate HAR sources for one Bearer and one Basic route
    When the HAR inventories are merged serialized and restored
    Then both mechanisms retain the Authorization header name
    And each authorization alternative has a distinct endpoint and matching session binding
    And inventory retains only redacted authentication identities
    And no plaintext credential enters saved inventory evidence

  Scenario: Authenticated imports keep explicit session identity end to end
    Given authenticated HAR OpenAPI Postman and raw HTTP sources
    When the sources are imported serialized merged and restored offline
    Then every authenticated endpoint keeps its explicit matching session
    And Bearer Basic and API-key identities retain only credential-free metadata
    And no plaintext credential enters persisted inventory evidence

  Scenario: Same-scheme sources remain distinct through merge
    Given duplicate and distinct sources using the same authentication scheme
    When the authenticated inventories are merged in different orders
    Then endpoint and session references remain valid and source scoped
    And the merged identity is stable without conflating credential contexts

  Scenario: Invalid endpoint session references fail closed
    Given inventories with missing malformed or conflicting endpoint session references
    When serialization and deserialization are attempted
    Then each invalid association fails without disclosing source content

  Scenario: GraphQL observations survive opaque response redaction
    Given GraphQL object access denial and indeterminate response bodies
    When the responses are serialized and restored repeatedly
    Then the non-secret access observations remain unchanged
    And no response payload is retained in the saved evidence
    And old digest-only evidence without observations remains unknown

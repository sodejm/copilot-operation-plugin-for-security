Feature: Offline credential redaction

  Scenario: Masking sensitive bearer tokens in saved output
    Given a stream redactor configured with default patterns
    When redacting the stream text "Authorization: Bearer secret_access_token_12345678"
    Then the redacted text contains "Bearer [REDACTED:TOKEN]"
    And the secret "secret_access_token_12345678" is not in the redacted text

  Scenario: Masking known engagement secret in saved output
    Given a stream redactor configured with known secret "ClientProdSecret2026!"
    When redacting the stream text "Connecting using ClientProdSecret2026! to admin console"
    Then the redacted text contains "[REDACTED:SECRET]"
    And the secret "ClientProdSecret2026!" is not in the redacted text

  Scenario: Masking a synthetic token in saved bytes
    Given a stream redactor configured with default patterns
    When redacting saved bytes containing a synthetic GitHub token
    Then the redacted text contains "[REDACTED:GITHUB_TOKEN]"
    And the synthetic token is absent from the redacted text

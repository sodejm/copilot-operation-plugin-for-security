Feature: Self-contained offline logging and patch launchers
  Scenario: Check CVE evidence without asserting reachability
    Given a copied offline logging pack
    When the operator scaffolds an unresolved report and fingerprints local evidence
    Then original evidence passes and changed evidence fails without reachability analysis

  Scenario: Draft environment-aware logging guidance from local context
    Given a copied offline logging pack
    When the operator drafts recommendations from partial Flask and AWS context
    Then the draft preserves coverage and contains actionable guidance without source secrets

  Scenario: Review user-owned local Git changes without running code
    Given a copied offline logging pack
    When the operator reviews two pinned revisions containing a non-executable review sentinel
    Then the review reports pinned commits and leaves code and hook sentinels untouched

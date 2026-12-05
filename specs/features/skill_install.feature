Feature: Install offline defensive skills into a host project
  Scenario: Install a self-contained pack and repeat it safely
    Given an empty project for offline defensive skills
    When the operator installs the Codex skill pack twice
    Then every curated skill has bundled runtime assets
    And the second installation reports every skill unchanged

  Scenario: Preserve a conflicting user skill
    Given a project containing a conflicting user skill
    When the operator tries to install the Codex skill pack
    Then installation fails before adding any skills

  Scenario: Account for the remaining catalog skills in the installed pack
    Given an empty project for offline defensive skills
    When the operator installs the reviewed Codex skill pack
    Then every catalog skill outside the original pack has a documented disposition
    And the installed skill names match the accepted catalog entries

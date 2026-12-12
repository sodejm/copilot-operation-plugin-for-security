Feature: Persist local orchestration handoffs without granting execution

  Scenario: Run survives process restart
    Given a private store bound to a checkout snapshot
    When two handoffs with the same evidence are written and the store reopens in a new process
    Then the run retains its plan, ordered handoffs, versions, and exact deduplicated evidence

  Scenario: Concurrent writers leave one complete transition
    Given a private store with a new run
    When two independent writers append against version zero
    Then exactly one transition commits and the loser leaves no rows

  Scenario: Interrupted write leaves no partial history
    Given a private store with one committed handoff
    When another process exits in the middle of a transaction
    Then the committed state survives and a complete retry can commit

  Scenario: Checkout drift is rejected
    Given a private store bound to a checkout snapshot
    When the snapshot or physical checkout directory changes
    Then the saved run cannot be resumed through the changed binding

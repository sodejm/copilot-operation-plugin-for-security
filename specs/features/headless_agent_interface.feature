Feature: Progressive headless workbench requests
  Exploratory collaboration is lightweight and never grants execution authority.

  Scenario: Start from a task without formal engagement setup
    Given a task to inspect a supplied sample
    When the harness creates an exploratory work request
    Then the request succeeds without an Engagement or ActionPlan

  Scenario: Escalate a loose request without authorizing execution
    Given a task to inspect a supplied sample
    When the harness proposes controlled execution
    Then separate exact-plan approval is required and authority remains absent

  Scenario: Reject agent-selected host paths
    Given a task to inspect a supplied sample
    When the harness supplies a host output path to the tool
    Then the invocation fails without echoing the supplied path

  Scenario: Resume an explicitly accepted local task
    Given a private local operation runtime
    When the harness durably accepts a sample task
    Then the task is queued without execution
    When the harness resumes the accepted sample task
    Then its result is persisted and another resume does not repeat the attempt

  Scenario: Stateful operations do not silently configure themselves
    Given a task to inspect a supplied sample
    When the harness asks for durable status without runtime configuration
    Then the runtime blocks without creating state

  Scenario: Retry exact work after a verified pre-dispatch absence
    Given an authority-backed remote lifecycle runtime
    When a controlled attempt expires before remote dispatch
    Then authenticated not-found leaves the run uncertain
    When the harness resumes the exact immutable execution
    Then one authority consumption permits exactly one effect

  Scenario: Lost replies and replaced journals do not restore authority
    Given an authority-backed remote lifecycle runtime
    When a worker reply is lost after authority consumption and its journal is replaced
    Then authenticated not-found leaves the run uncertain
    When the harness resumes the exact immutable execution
    Then consumed authority prevents duplicate effects and uncertainty remains

  Scenario: Cancellation before remote admission fences delayed execution
    Given an authority-backed remote lifecycle runtime
    When cancellation reaches the remote journal before delayed admission
    Then authenticated cancellation prevents worker dispatch

  Scenario: A replacement journal cannot cancel historical effects
    Given an authority-backed remote lifecycle runtime
    When a controlled attempt expires before remote dispatch
    Then authenticated not-found leaves the run uncertain
    When the remote journal is replaced before cancellation
    Then the run stays uncertain with cancellation intent and cannot retry

  Scenario: Cancelled pure work is not retried after lease expiry
    Given a private local operation runtime
    When the harness durably accepts a sample task
    When the running pure attempt is cancelled and its lease expires
    Then recovery cancels the pure attempt without another handler call

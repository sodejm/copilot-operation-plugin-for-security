Feature: Web Application and API Security Assessment Domains (E05.02-E05.06)
  As an authorized web application security specialist
  I want deterministic, scope-enforced assessment workflows for auth, injection, files, routing, and business logic
  So that findings are grounded in observable proofs, negative controls, and verified cleanup

  Scenario: Access control matrix differentiates shared access, boundary failures, and missing identities
    Given controlled identities and an expected-access matrix with shared, restricted, and unassessed rules
    When the access control assessor evaluates the target application
    Then intended shared access is marked "intended_shared_access"
    And unauthorized access is marked "privilege_boundary_failure"
    And missing identities fail closed as "incomplete"

  Scenario: Injection assessor requires observable canary proof and rejects unverified anomalies
    Given an injection target returning an evaluated canary for SSTI and a 500 error without proof for SQLi
    When the injection boundary assessor executes canary probes and negative controls
    Then SSTI is marked "confirmed" with observable_proof true
    And the 500 error without proof is marked "unverified_anomaly"

  Scenario: File handling assessor verifies canary exposure and removes uploaded artifacts
    Given a file download endpoint exposing a synthetic canary and an upload cleanup endpoint
    When the file handling assessor runs
    Then the finding is marked "confirmed" with artifact_cleanup_verified true

  Scenario: Backend boundary assessor denies out-of-scope cloud metadata SSRF and correlates in-scope checks
    Given a frontend-backend topology and SSRF probes targeting cloud metadata and an allowed backend host
    When the backend boundary assessor evaluates the probes
    Then the cloud metadata destination is denied as "denied_out_of_scope"
    And the correlated in-scope probe is marked "confirmed"

  Scenario: Browser and workflow assessor distinguishes reflected input from executed effects and reverses canary transactions
    Given an XSS probe that reflects without execution and a race-condition probe with a reversal endpoint
    When the browser and workflow assessor runs within concurrency budget
    Then the reflected XSS is marked "input_reflected_not_executed"
    And the race condition is marked "confirmed" with transaction_reversed true

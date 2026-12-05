"""Step definitions for web_api_assessment_domains.feature."""

from __future__ import annotations

from pytest_bdd import given, scenarios, then, when

from cops.web_api import (
    AccessOutcome,
    AuthBoundaryType,
    BackendBoundaryCase,
    BackendBoundaryType,
    BackendOutcome,
    CanaryProbe,
    ConcurrencyBudget,
    ControlledIdentity,
    ExpectedAccessRule,
    FileBoundaryCase,
    FileBoundaryType,
    FileOutcome,
    FrontendBackendTopology,
    InjectionOutcome,
    InterpreterBoundaryType,
    OfflineSyntheticWebDispatcher,
    ReplayPolicy,
    WorkflowBoundaryType,
    WorkflowCase,
    WorkflowOutcome,
    assess_access_control,
    assess_backend_boundaries,
    assess_browser_and_workflows,
    assess_file_handling,
    assess_injection_boundaries,
)

scenarios("../../specs/features/web_api_assessment_domains.feature")


@given(
    "controlled identities and an expected-access matrix with shared, restricted, and unassessed rules",
    target_fixture="auth_ctx",
)
def given_auth_ctx():
    disp = OfflineSyntheticWebDispatcher()
    disp.register("GET", "https://api.local/shared", role_id="alice", status_code=200, body="shared")
    disp.register("GET", "https://api.local/secret/1", role_id="bob", status_code=200, body="secret")
    return {
        "disp": disp,
        "identities": [
            ControlledIdentity("alice", "user", "cred://alice"),
            ControlledIdentity("bob", "user", "cred://bob"),
        ],
        "matrix": [
            ExpectedAccessRule("e-shared", "GET", "https://api.local/shared", "alice", True, shared_access=True),
            ExpectedAccessRule("e-idor", "GET", "https://api.local/secret/1", "bob", False, boundary_type=AuthBoundaryType.IDOR_OBJECT),
            ExpectedAccessRule("e-missing", "GET", "https://api.local/admin", "ghost", False, boundary_type=AuthBoundaryType.FUNCTION_AUTH),
        ],
    }


@when("the access control assessor evaluates the target application", target_fixture="auth_report")
def when_auth_assess(auth_ctx):
    return assess_access_control(
        identities=auth_ctx["identities"],
        matrix=auth_ctx["matrix"],
        policy=ReplayPolicy(allowed_hosts=frozenset({"api.local"}), allowed_identities=frozenset({"alice", "bob"})),
        dispatcher=auth_ctx["disp"],
    )


@then('intended shared access is marked "intended_shared_access"')
def then_shared(auth_report):
    assert auth_report.assertions[0].outcome == AccessOutcome.INTENDED_SHARED_ACCESS


@then('unauthorized access is marked "privilege_boundary_failure"')
def then_priv_fail(auth_report):
    assert auth_report.assertions[1].outcome == AccessOutcome.PRIVILEGE_BOUNDARY_FAILURE


@then('missing identities fail closed as "incomplete"')
def then_incomplete(auth_report):
    assert auth_report.assertions[2].outcome == AccessOutcome.INCOMPLETE
    assert auth_report.status == "incomplete"


@given(
    "an injection target returning an evaluated canary for SSTI and a 500 error without proof for SQLi",
    target_fixture="inj_ctx",
)
def given_inj_ctx():
    disp = OfflineSyntheticWebDispatcher()
    disp.register("GET", "https://api.local/tpl?x=%7B%7B7%2A7%7D%7D", status_code=200, body="49")
    disp.register("GET", "https://api.local/tpl?x=plain", status_code=200, body="plain")
    disp.register("GET", "https://api.local/sql?q=%27", status_code=500, body="db error")
    disp.register("GET", "https://api.local/sql?q=ok", status_code=200, body="rows")
    return disp


@when("the injection boundary assessor executes canary probes and negative controls", target_fixture="inj_report")
def when_inj_assess(inj_ctx):
    return assess_injection_boundaries(
        probes=[
            CanaryProbe("ssti-1", InterpreterBoundaryType.SSTI, "GET", "https://api.local/tpl", "x", "{{7*7}}", "49", "plain"),
            CanaryProbe("sqli-1", InterpreterBoundaryType.SQL_INJECTION, "GET", "https://api.local/sql", "q", "'", "CANARY_SQL", "ok"),
        ],
        policy=ReplayPolicy(allowed_hosts=frozenset({"api.local"}), allowed_identities=frozenset({"tester"})),
        dispatcher=inj_ctx,
    )


@then('SSTI is marked "confirmed" with observable_proof true')
def then_ssti_confirmed(inj_report):
    assert inj_report.findings[0].outcome == InjectionOutcome.CONFIRMED
    assert inj_report.findings[0].observable_proof is True


@then('the 500 error without proof is marked "unverified_anomaly"')
def then_sqli_anomaly(inj_report):
    assert inj_report.findings[1].outcome == InjectionOutcome.UNVERIFIED_ANOMALY


@given("a file download endpoint exposing a synthetic canary and an upload cleanup endpoint", target_fixture="file_ctx")
def given_file_ctx():
    disp = OfflineSyntheticWebDispatcher()
    disp.register("GET", "https://api.local/dl?file=../../canary.txt", status_code=200, body="COPS-FILE-CANARY")
    disp.register("DELETE", "https://api.local/up/tmp.txt", status_code=204, body="")
    return disp


@when("the file handling assessor runs", target_fixture="file_report")
def when_file_assess(file_ctx):
    return assess_file_handling(
        cases=[
            FileBoundaryCase(
                "f1",
                FileBoundaryType.PATH_TRAVERSAL,
                "GET",
                "https://api.local/dl",
                upload_artifact_name="tmp.txt",
                cleanup_url="https://api.local/up/tmp.txt",
            )
        ],
        policy=ReplayPolicy(allowed_hosts=frozenset({"api.local"}), allowed_identities=frozenset({"tester"})),
        dispatcher=file_ctx,
    )


@then('the finding is marked "confirmed" with artifact_cleanup_verified true')
def then_file_confirmed(file_report):
    assert file_report.findings[0].outcome == FileOutcome.CONFIRMED
    assert file_report.findings[0].artifact_cleanup_verified is True


@given("a frontend-backend topology and SSRF probes targeting cloud metadata and an allowed backend host", target_fixture="backend_ctx")
def given_backend_ctx():
    disp = OfflineSyntheticWebDispatcher()
    disp.register("GET", "https://app.local/proxy?target=https%3A//backend.local/ping", status_code=200, body="tok-99")
    disp.register("GET", "https://app.local/proxy", status_code=200, body="baseline")
    return disp


@when("the backend boundary assessor evaluates the probes", target_fixture="backend_report")
def when_backend_assess(backend_ctx):
    return assess_backend_boundaries(
        topology=FrontendBackendTopology(frontend_host="app.local", backend_host="backend.local"),
        cases=[
            BackendBoundaryCase("ssrf-meta", BackendBoundaryType.SSRF, "GET", "https://app.local/proxy", "tok-99", callback_or_backend_url="http://169.254.169.254/latest"),
            BackendBoundaryCase("ssrf-in", BackendBoundaryType.SSRF, "GET", "https://app.local/proxy", "tok-99", callback_or_backend_url="https://backend.local/ping"),
        ],
        policy=ReplayPolicy(allowed_hosts=frozenset({"app.local"}), allowed_identities=frozenset({"tester"})),
        dispatcher=backend_ctx,
    )


@then('the cloud metadata destination is denied as "denied_out_of_scope"')
def then_meta_denied(backend_report):
    assert backend_report.findings[0].outcome == BackendOutcome.DENIED_OUT_OF_SCOPE


@then('the correlated in-scope probe is marked "confirmed"')
def then_backend_confirmed(backend_report):
    assert backend_report.findings[1].outcome == BackendOutcome.CONFIRMED


@given("an XSS probe that reflects without execution and a race-condition probe with a reversal endpoint", target_fixture="wf_ctx")
def given_wf_ctx():
    disp = OfflineSyntheticWebDispatcher()
    disp.register("GET", "https://app.local/bio", role_id="alice", status_code=200, body="<p>xss-canary</p>")
    disp.register("POST", "https://app.local/coupon", role_id="alice", status_code=200, body="applied")
    disp.register("POST", "https://app.local/coupon/undo", role_id="alice", status_code=200, body="reverted")
    return disp


@when("the browser and workflow assessor runs within concurrency budget", target_fixture="wf_report")
def when_wf_assess(wf_ctx):
    return assess_browser_and_workflows(
        cases=[
            WorkflowCase("xss-1", WorkflowBoundaryType.XSS, "GET", "https://app.local/bio", canary_marker="xss-canary", executed_effect_marker="EXEC"),
            WorkflowCase("race-1", WorkflowBoundaryType.RACE_CONDITION, "POST", "https://app.local/coupon", concurrency_count=2, reverse_url="https://app.local/coupon/undo"),
        ],
        policy=ReplayPolicy(allowed_hosts=frozenset({"app.local"}), allowed_identities=frozenset({"alice"})),
        dispatcher=wf_ctx,
        budget=ConcurrencyBudget(max_concurrent=2, max_transactions=5),
    )


@then('the reflected XSS is marked "input_reflected_not_executed"')
def then_xss_reflected(wf_report):
    assert wf_report.findings[0].outcome == WorkflowOutcome.INPUT_REFLECTED_NOT_EXECUTED


@then('the race condition is marked "confirmed" with transaction_reversed true')
def then_race_confirmed(wf_report):
    assert wf_report.findings[1].outcome == WorkflowOutcome.CONFIRMED
    assert wf_report.findings[1].transaction_reversed is True

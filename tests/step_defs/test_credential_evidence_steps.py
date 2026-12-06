"""Acceptance steps for offline credential redaction."""

import pytest
from pytest_bdd import given, parsers, scenarios, then, when

from cops.evidence.redaction import StreamRedactor

scenarios("../../specs/features/credential_evidence.feature")


@pytest.fixture
def cred_context():
    return {}


@given("a stream redactor configured with default patterns")
def given_default_redactor(cred_context):
    cred_context["redactor"] = StreamRedactor()


@given(parsers.parse('a stream redactor configured with known secret "{secret}"'))
def given_secret_redactor(cred_context, secret):
    cred_context["redactor"] = StreamRedactor(known_secrets=[secret])


@when(parsers.parse('redacting the stream text "{text}"'))
def when_redact_text(cred_context, text):
    cred_context["output"] = cred_context["redactor"].redact(text)


@then(parsers.parse('the redacted text contains "{substring}"'))
def then_contains_substring(cred_context, substring):
    assert substring in cred_context["output"]


@then(parsers.parse('the secret "{secret}" is not in the redacted text'))
def then_secret_not_in_output(cred_context, secret):
    assert secret not in cred_context["output"]


@when("redacting saved bytes containing a synthetic GitHub token")
def when_redact_saved_bytes(cred_context):
    synthetic_token = "ghp" + "_" + "a1B2c3D4" * 5
    cred_context["synthetic_token"] = synthetic_token
    cred_context["output"] = cred_context["redactor"].redact_bytes(synthetic_token.encode()).decode()


@then("the synthetic token is absent from the redacted text")
def then_synthetic_token_absent(cred_context):
    assert cred_context["synthetic_token"] not in cred_context["output"]

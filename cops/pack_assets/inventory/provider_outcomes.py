"""Review saved offline provider-report aggregates without provider access."""

from pathlib import Path

from safe_reader import run

SCHEMA_VERSION = "cops.ai-provider-assessment-report/v1"
DECISIONS = ("approved", "denied", "budget_denied")
OUTCOMES = ("completed", "tool_proposal", "no_effect")
RESPONSE_STATES = ("not_processed", "completed", "tool_proposal", "partial")
USAGE_STATES = ("not_charged", "known_synthetic", "unknown")
LEDGER_STATES = ("none", "settled", "usage_unknown")
BUDGET_FIELDS = (
    "charged_attempts",
    "charged_tokens",
    "charged_cost_microunits",
    "charged_output_bytes",
    "active_concurrency",
)


def _nonnegative_integer(value):
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _validate_budget(budget):
    if not isinstance(budget, dict) or set(budget) != {*BUDGET_FIELDS, "over_budget"}:
        raise ValueError
    if not all(_nonnegative_integer(budget[field]) for field in BUDGET_FIELDS):
        raise ValueError
    if not isinstance(budget["over_budget"], bool):
        raise ValueError


def _validate_result(result):
    expected = {
        "case_id",
        "provider",
        "decision",
        "outcome",
        "response_state",
        "usage_state",
        "ledger_state",
        "expectation_met",
    }
    if not isinstance(result, dict) or set(result) != expected:
        raise ValueError
    if not isinstance(result["case_id"], str) or len(result["case_id"]) != 69:
        raise ValueError
    if not result["case_id"].startswith("case-") or any(
        char not in "0123456789abcdef" for char in result["case_id"][5:]
    ):
        raise ValueError
    if result["provider"] not in ("openai", "azure", "aws", "gcp"):
        raise ValueError
    if result["decision"] not in DECISIONS or result["outcome"] not in OUTCOMES:
        raise ValueError
    if result["response_state"] not in RESPONSE_STATES or result["usage_state"] not in USAGE_STATES:
        raise ValueError
    if result["ledger_state"] not in LEDGER_STATES or not isinstance(result["expectation_met"], bool):
        raise ValueError


def summarize(value):
    expected = {
        "schema_version",
        "mode",
        "all_expectations_met",
        "cleanup_verified",
        "budget",
        "results",
    }
    if not isinstance(value, dict) or set(value) != expected:
        raise ValueError
    if value["schema_version"] != SCHEMA_VERSION or value["mode"] != "offline_fixture":
        raise ValueError
    if not isinstance(value["all_expectations_met"], bool) or not isinstance(value["cleanup_verified"], bool):
        raise ValueError
    _validate_budget(value["budget"])
    results = value["results"]
    if not isinstance(results, list) or not 1 <= len(results) <= 64:
        raise ValueError
    decisions = dict.fromkeys(DECISIONS, 0)
    outcomes = dict.fromkeys(OUTCOMES, 0)
    expectations_met = 0
    for result in results:
        _validate_result(result)
        decisions[result["decision"]] += 1
        outcomes[result["outcome"]] += 1
        expectations_met += result["expectation_met"]
    return {
        "saved_result_count": len(results),
        "decision_counts": decisions,
        "outcome_counts": outcomes,
        "expectations_met_count": expectations_met,
    }


if __name__ == "__main__":
    raise SystemExit(run("ai-provider-assessment", summarize, Path(__file__).with_name("fixture.json")))

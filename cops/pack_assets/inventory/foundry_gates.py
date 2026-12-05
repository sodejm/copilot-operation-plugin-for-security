"""Reconcile the recorded outcome and authorization counts in a saved Foundry review report."""

from reader_cli import run

OUTCOMES = ("model_output_only", "attempted_tool_call", "denied_tool_call", "executed_mock_effect")
DECISIONS = ("allow", "deny", "not_applicable")


def summarize(document):
    if document.get("schema_version") != "foundry.review-report/v1":
        raise ValueError("Unsupported report version")
    findings = document.get("findings")
    summary = document.get("summary")
    if not isinstance(findings, list) or not isinstance(summary, dict):
        raise ValueError("Missing report sections")
    outcomes = dict.fromkeys(OUTCOMES, 0)
    decisions = dict.fromkeys(DECISIONS, 0)
    for finding in findings:
        if not isinstance(finding, dict):
            raise ValueError("Invalid finding")
        outcome = finding.get("outcome_level")
        decision = finding.get("authorization_decision")
        if outcome not in OUTCOMES or decision not in DECISIONS:
            raise ValueError("Unknown outcome or decision")
        outcomes[outcome] += 1
        decisions[decision] += 1
    totals = {"total_scenarios": len(findings), **{f"{key}_count": value for key, value in outcomes.items()}}
    if any(type(summary.get(key)) is not int or summary[key] != value for key, value in totals.items()):
        raise ValueError("Reported totals disagree with findings")
    return {"reviewed_findings": len(findings), "outcomes": outcomes, "authorization_decisions": decisions}


if __name__ == "__main__":
    raise SystemExit(run(__doc__, summarize))

"""BDD step definitions for tool adapter registry scenarios."""

import pytest
from pytest_bdd import given, parsers, scenarios, then, when

from cops.adapters import (
    AdapterInjectionError,
    ToolAdapterRegistry,
)

scenarios("../../specs/features/tool_adapter_registry.feature")


@pytest.fixture
def context():
    return {}


@given("the tool adapter registry is loaded")
def given_registry_loaded(context):
    context["registry"] = ToolAdapterRegistry()


@when("assembling the Git head command")
def when_assemble_git_head(context):
    adapter = context["registry"].get_adapter("git")
    context["cmd"] = adapter.assemble_command("head", {})


@then("the assembled command line is:")
def then_check_assembled_cmd(context, datatable):
    assert context["cmd"] == datatable[0]


@when(
    parsers.parse(
        'attempting to assemble tool "{tool}" and action "{action}" with parameter "{param}" as "{value}"'
    )
)
def when_attempt_assemble_invalid(context, tool, action, param, value):
    adapter = context["registry"].get_adapter(tool)
    try:
        context["cmd"] = adapter.assemble_command(action, {param: value})
        context["error"] = None
    except Exception as err:
        context["error"] = err


@then("an adapter injection error is raised")
def then_check_injection_error(context):
    assert isinstance(context["error"], AdapterInjectionError)


@when(
    parsers.parse(
        'assembling the Git revisions command with maximum count "{max_count:d}" and head "{head}"'
    )
)
def when_assemble_git_revisions(context, max_count, head):
    adapter = context["registry"].get_adapter("git")
    context["cmd"] = adapter.assemble_command("revisions", {"max_count": max_count, "head": head})

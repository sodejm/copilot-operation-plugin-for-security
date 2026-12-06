"""Validate retained local Git metadata templates without executing commands."""

import pytest

from cops.adapters import AdapterError, AdapterInjectionError, AdapterParameterError, ToolAdapterRegistry


def test_registry_lists_only_retained_local_tool():
    assert ToolAdapterRegistry().list_tools() == ["git"]


def test_git_adapter_reads_local_metadata():
    git = ToolAdapterRegistry().get_adapter("git")
    assert git.assemble_command("head") == ["git", "rev-parse", "--verify", "HEAD^{commit}"]
    assert git.assemble_command("revisions", {"max_count": 25, "head": "HEAD"}) == [
        "git",
        "rev-list",
        "--all",
        "--max-count",
        "25",
        "HEAD",
    ]
    commit = "a" * 40
    assert git.assemble_command("tree", {"commit": commit}) == ["git", "ls-tree", "-rz", "--full-tree", commit]


def test_git_adapter_rejects_injection():
    git = ToolAdapterRegistry().get_adapter("git")
    with pytest.raises(AdapterInjectionError, match="Shell metacharacters detected"):
        git.assemble_command("tree", {"commit": "hello; rm -rf /"})


def test_git_adapter_rejects_path_traversal():
    git = ToolAdapterRegistry().get_adapter("git")
    with pytest.raises(AdapterInjectionError, match="Directory climbing or path traversal"):
        git.assemble_command("blob", {"object_id": "../etc/passwd"})


@pytest.mark.parametrize("value", ["not-an-object", "--help", "a" * 39])
def test_git_adapter_rejects_invalid_object_identity(value):
    git = ToolAdapterRegistry().get_adapter("git")
    with pytest.raises(AdapterParameterError, match="does not match regex pattern"):
        git.assemble_command("tree", {"commit": value})


@pytest.mark.parametrize("value", [0, -1, 100000])
def test_git_adapter_rejects_unbounded_revision_count(value):
    git = ToolAdapterRegistry().get_adapter("git")
    with pytest.raises(AdapterParameterError, match="does not match regex pattern"):
        git.assemble_command("revisions", {"max_count": value})


@pytest.mark.parametrize("value", ["invalid", True])
def test_git_adapter_rejects_noninteger_revision_count(value):
    git = ToolAdapterRegistry().get_adapter("git")
    with pytest.raises(AdapterParameterError, match="must be an integer"):
        git.assemble_command("revisions", {"max_count": value})


def test_git_adapter_missing_required():
    git = ToolAdapterRegistry().get_adapter("git")
    with pytest.raises(AdapterParameterError, match="Missing required parameter 'max_count'"):
        git.assemble_command("revisions", {})


def test_adapter_unknown_action():
    git = ToolAdapterRegistry().get_adapter("git")
    with pytest.raises(AdapterError, match="Action 'unknown' is not supported"):
        git.assemble_command("unknown", {})


def test_adapter_unknown_parameter():
    git = ToolAdapterRegistry().get_adapter("git")
    with pytest.raises(AdapterParameterError, match="Unknown parameters"):
        git.assemble_command("head", {"extra": "forbidden"})


def test_adapter_rejects_nonlocal_revision_source():
    git = ToolAdapterRegistry().get_adapter("git")
    with pytest.raises(AdapterParameterError, match="not in allowed values"):
        git.assemble_command("revisions", {"max_count": 1, "head": "https://example.invalid/repository"})

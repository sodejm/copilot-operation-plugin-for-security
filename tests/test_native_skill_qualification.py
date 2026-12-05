"""Failure boundaries for the native, offline skill qualification tool."""

from pathlib import Path

import pytest

from tools.qualify_native_skills import (
    OpenCodeAPI,
    QualificationError,
    clean_environment,
    command_record,
    opencode_discover,
    validate_manifests,
)


def entries(root, names=("cops-one", "cops-two")):
    result = []
    for name in names:
        manifest = root / name / "SKILL.md"
        manifest.parent.mkdir(parents=True, exist_ok=True)
        manifest.write_text(f"---\nname: {name}\n---\n", encoding="utf-8")
        result.append({"name": name, "path": str(manifest), "enabled": True})
    return result


def test_exact_manifest_set_accepts_discovered_paths(tmp_path):
    expected = {e["name"]: Path(e["path"]) for e in entries(tmp_path)}
    assert validate_manifests(entries(tmp_path), expected) == expected


@pytest.mark.parametrize("fault", ["duplicate", "missing", "unexpected", "disabled", "relocated"])
def test_rejects_discovery_mismatches(tmp_path, fault):
    actual = entries(tmp_path)
    expected = {e["name"]: Path(e["path"]) for e in actual}
    if fault == "duplicate":
        actual.append(actual[0].copy())
    elif fault == "missing":
        actual.pop()
    elif fault == "unexpected":
        actual += entries(tmp_path, ("cops-extra",))
    elif fault == "disabled":
        actual[0]["enabled"] = False
    else:
        actual[0]["path"] = str(tmp_path / "elsewhere" / "SKILL.md")
    with pytest.raises(QualificationError):
        validate_manifests(actual, expected)


def test_rejects_manifest_symlink_escape(tmp_path):
    installed = tmp_path / "installed"
    actual = entries(installed, ("cops-one",))
    manifest = Path(actual[0]["path"])
    expected = {"cops-one": manifest}
    outside = tmp_path / "outside.md"
    outside.write_text("untrusted", encoding="utf-8")
    manifest.unlink()
    manifest.symlink_to(outside)
    with pytest.raises(QualificationError, match="symlink"):
        validate_manifests(actual, expected)


def test_clean_environment_excludes_credentials_and_python_overrides(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "do-not-copy")
    monkeypatch.setenv("PYTHONPATH", "do-not-copy")
    monkeypatch.setenv("HTTP_PROXY", "do-not-copy")
    env = clean_environment(tmp_path, [Path("/usr/bin")])
    assert not {"OPENAI_API_KEY", "PYTHONPATH", "HTTP_PROXY"} & env.keys()
    assert env["HOME"] == str(tmp_path / "home")
    assert Path(env["CODEX_HOME"]).is_dir()
    assert all(Path(env[key]).is_dir() for key in env if key.endswith("_HOME"))


class SkillAPI:
    def __init__(self, responses):
        self.responses = iter(responses)
        self.calls = 0

    def request(self, path):
        assert path == "/api/skill"
        self.calls += 1
        return next(self.responses)


def test_opencode_waits_for_project_and_separates_virtual_builtins(tmp_path):
    actual = entries(tmp_path)
    expected = {e["name"]: Path(e["path"]) for e in actual}
    native = [{"id": e["name"], "path": e["path"]} for e in actual]
    builtin = {"id": "report", "path": "skill://report/SKILL.md"}
    api = SkillAPI([[builtin], [builtin, *native]])
    found, builtin_count = opencode_discover(api, expected, 1)
    assert found == expected
    assert builtin_count == 1
    assert api.calls == 2


@pytest.mark.parametrize("fault", ["virtual_expected", "virtual_extra", "filesystem_extra", "duplicate", "deadline"])
def test_opencode_rejects_hidden_or_incomplete_discovery(tmp_path, fault):
    actual = entries(tmp_path, ("cops-one",))
    expected = {e["name"]: Path(e["path"]) for e in actual}
    native = [{"id": e["name"], "path": e["path"]} for e in actual]
    if fault == "virtual_expected":
        native[0]["path"] = "skill://cops-one/SKILL.md"
    elif fault == "virtual_extra":
        native.append({"id": "cops-extra", "path": "skill://cops-extra/SKILL.md"})
    elif fault == "filesystem_extra":
        native.append({"id": "other", "path": str(tmp_path / "unexpected" / "SKILL.md")})
    elif fault == "duplicate":
        native += native[:]
    else:
        native = []
    with pytest.raises(QualificationError):
        opencode_discover(SkillAPI([native]), expected, 0)


@pytest.mark.parametrize(
    "result",
    [
        {"exitCode": 1, "stdout": "failed", "stderr": ""},
        {"exitCode": 0, "stdout": "", "stderr": ""},
    ],
)
def test_execution_failure_cannot_become_pass_evidence(tmp_path, result):
    with pytest.raises(QualificationError):
        command_record(result, "cops-one", "demo", tmp_path / "SKILL.md", tmp_path)


def test_execution_evidence_binds_manifest_without_raw_output(tmp_path):
    manifest = Path(entries(tmp_path, ("cops-one",))[0]["path"])
    record = command_record(
        {"exitCode": 0, "stdout": "demo result", "stderr": ""}, "cops-one", "demo", manifest, tmp_path
    )
    assert record["manifest"] == "cops-one/SKILL.md"
    assert record["exit_code"] == 0
    assert record["stdout_bytes"] == 11
    assert len(record["manifest_sha256"]) == 64
    assert "demo result" not in str(record)


@pytest.mark.parametrize(
    "url",
    [
        "https://127.0.0.1:123",
        "http://example.com:123",
        "file:///tmp/socket",
        "http://127.0.0.1:123/redirect",
        "http://user@127.0.0.1:123",
    ],
)
def test_opencode_rejects_nonisolated_origins(tmp_path, url):
    with pytest.raises(QualificationError, match="loopback"):
        OpenCodeAPI(url, "ephemeral", tmp_path, 1)

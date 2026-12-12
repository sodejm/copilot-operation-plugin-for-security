"""Regression checks for the shared local and CI offline test runner."""

from pathlib import Path
from subprocess import CompletedProcess

import pytest

from scripts.agent import check_offline_pack


def test_main_runs_both_explicit_groups(monkeypatch):
    calls = []

    def run(command, *, cwd, check):
        calls.append(command)
        assert cwd == Path(__file__).resolve().parents[1]
        assert check is False
        return CompletedProcess(command, 0)

    monkeypatch.setattr(check_offline_pack.subprocess, "run", run)
    monkeypatch.setattr(check_offline_pack.sys, "executable", "python path with spaces")
    assert check_offline_pack.main() == 0
    offline, isolated = calls
    prefix = ["python path with spaces", "-m", "pytest", "-q"]
    assert offline[:4] == isolated[:4] == prefix
    modules = offline[4:-2]
    assert len(modules) == len(set(modules))
    assert all(name.startswith("tests/") and name.endswith(".py") for name in modules)
    assert all((check_offline_pack.ROOT / name).is_file() for name in modules)
    assert {
        "tests/test_pack_artifacts.py",
        "tests/test_governance_evidence_package.py",
        "tests/test_sbom.py",
        "tests/test_skill_install.py",
    } <= set(modules)
    case = "test_installed_runtimes_are_self_contained"
    assert offline[-2:] == ["-k", f"not {case}"]
    assert isolated[4:] == ["tests/test_skill_install.py", "-k", case]


@pytest.mark.parametrize("status_codes", [(1, 0), (0, 5)])
def test_main_fails_when_either_group_fails(monkeypatch, status_codes):
    remaining = iter(status_codes)

    def run(command, **_kwargs):
        return CompletedProcess(command, next(remaining))

    monkeypatch.setattr(check_offline_pack.subprocess, "run", run)
    assert check_offline_pack.main() == 1
    assert list(remaining) == []


def test_coverage_runs_disjoint_groups_before_one_report(monkeypatch):
    calls = []

    def run(command, *, cwd, check):
        calls.append(command)
        assert cwd == check_offline_pack.ROOT
        assert check is False
        return CompletedProcess(command, 0)

    monkeypatch.setattr(check_offline_pack.subprocess, "run", run)
    monkeypatch.setattr(check_offline_pack.sys, "executable", "python path with spaces")
    assert check_offline_pack.main(coverage=True) == 0
    python = "python path with spaces"
    prefix = [
        python,
        "-m",
        "coverage",
        "run",
        "--branch",
        "--omit=*/cops-auth-source-*/*,*/pytest-of-*/pytest-*/*",
    ]
    case = "test_installed_runtimes_are_self_contained"
    assert calls == [
        [*prefix, "-m", "pytest", "-k", f"not {case}"],
        [*prefix, "--append", "-m", "pytest", "tests/test_skill_install.py", "-k", case],
        [python, "-m", "coverage", "report"],
    ]


def test_coverage_propagates_test_and_report_failures(monkeypatch):
    for status_codes, expected in (((1, 0), 1), ((0, 5), 1), ((0, 0, 3), 3)):
        remaining = iter(status_codes)

        def run(command, **_kwargs):
            return CompletedProcess(command, next(remaining))

        monkeypatch.setattr(check_offline_pack.subprocess, "run", run)
        assert check_offline_pack.main(coverage=True) == expected
        assert list(remaining) == []

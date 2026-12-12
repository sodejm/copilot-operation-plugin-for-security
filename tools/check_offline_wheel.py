#!/usr/bin/env python3
"""Verify the installed COPS CLI, run store, and offline Phase 1 skill demos.

This is intentionally a local acceptance check.  It installs a freshly built
wheel into a temporary virtual environment, exercises the real console script,
then has that installed CLI copy the fixed pack into Codex and OpenCode layout
roots.  Every copied launcher receives only ``--help`` and its bundled
``demo`` command.  The helper never invokes a host service, a provider, a
retired execution command (other than its rejection check), or a network API.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

MAX_OUTPUT = 1_000_000
COMMAND_TIMEOUT_SECONDS = 60


class AcceptanceError(RuntimeError):
    """The packaged CLI or copied offline pack did not meet its contract."""


def _bounded_text(value: str) -> str:
    return value[-MAX_OUTPUT:]


def _run(command: list[str], *, cwd: Path, state_home: Path | None = None) -> subprocess.CompletedProcess[str]:
    """Run an explicitly owned local command with bounded diagnostic output."""

    environment = {
        key: value for key, value in os.environ.items() if key not in {"PYTHONHOME", "PYTHONPATH", "PYTHONSAFEPATH"}
    } | {"PYTHONUTF8": "1"}
    if state_home is not None:
        if not state_home.is_absolute():
            raise AcceptanceError("acceptance state directory must be absolute")
        environment["XDG_STATE_HOME"] = str(state_home)
    result = subprocess.run(
        command,
        cwd=cwd,
        # SystemRoot is necessary for child-process startup on Windows.  Do
        # not let a contributor's checkout imports leak into this wheel test.
        env=environment,
        capture_output=True,
        encoding="utf-8",
        timeout=COMMAND_TIMEOUT_SECONDS,
        check=False,
    )
    if len(result.stdout) > MAX_OUTPUT or len(result.stderr) > MAX_OUTPUT:
        raise AcceptanceError(f"command produced excessive output: {' '.join(command[:3])}")
    return result


def _require_success(
    command: list[str], *, cwd: Path, state_home: Path | None = None
) -> subprocess.CompletedProcess[str]:
    result = _run(command, cwd=cwd, state_home=state_home)
    if result.returncode:
        detail = result.stderr.strip() or result.stdout.strip()
        raise AcceptanceError(f"command failed ({result.returncode}): {' '.join(command)}\n{_bounded_text(detail)}")
    return result


def _wheel_from(directory: Path) -> Path:
    wheels = sorted(directory.glob("cops-*.whl"), key=lambda path: path.stat().st_mtime_ns, reverse=True)
    if not wheels:
        raise AcceptanceError(f"no COPS wheel found in {directory}")
    return wheels[0]


def _venv_executable(venv: Path, name: str) -> Path:
    directory = venv / ("Scripts" if os.name == "nt" else "bin")
    suffix = ".exe" if os.name == "nt" else ""
    path = directory / f"{name}{suffix}"
    if not path.is_file():
        raise AcceptanceError(f"venv executable is missing: {path}")
    return path


def _assert_diagnostic(cops: Path, cwd: Path) -> None:
    result = _require_success(
        [str(cops), "diagnostics", "--package", "sentinel-hunt-workbench", "--json"],
        cwd=cwd,
    )
    try:
        report = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise AcceptanceError("offline diagnostics did not return JSON") from error
    if not isinstance(report, dict) or not {"system", "tools", "summary"}.issubset(report):
        raise AcceptanceError("offline diagnostics JSON lacks system/tool/summary fields")
    packages = report.get("packages")
    if not isinstance(packages, list) or len(packages) != 1 or packages[0].get("status") != "ready":
        raise AcceptanceError("offline diagnostic did not report the bundled Sentinel package ready")


def _assert_retired_rejection(cops: Path, cwd: Path) -> None:
    result = _run([str(cops), "lab"], cwd=cwd)
    if result.returncode != 2 or "has been retired" not in result.stderr:
        raise AcceptanceError("retired execution command did not reject safely")


def _assert_detection_quality_review(cops: Path, cwd: Path, state: Path) -> None:
    """Run and resume the retained fixed review using only installed assets."""

    state.mkdir(mode=0o700)
    completed = _require_success(
        [str(cops), "run", "detection-quality-review", "--json"],
        cwd=cwd,
        state_home=state,
    )
    try:
        report = json.loads(completed.stdout)
    except json.JSONDecodeError as error:
        raise AcceptanceError("installed detection-quality review did not return JSON") from error
    run_id = report.get("run_id") if isinstance(report, dict) else None
    if (
        not isinstance(run_id, str)
        or len(run_id) != 32
        or report.get("status") != "verified"
        or report.get("totals", {}).get("total_cases") != 18
        or report.get("evidence_scope") != "bundled synthetic fixtures, offline reference evaluator"
    ):
        raise AcceptanceError("installed detection-quality review did not verify its two fixed fixture suites")
    resumed = _require_success([str(cops), "resume", run_id, "--json"], cwd=cwd, state_home=state)
    try:
        replay = json.loads(resumed.stdout)
    except json.JSONDecodeError as error:
        raise AcceptanceError("installed detection-quality resume did not return JSON") from error
    if (
        not isinstance(replay, dict)
        or replay.get("run_id") != run_id
        or [suite.get("disposition") for suite in replay.get("suites", [])] != ["reused", "reused"]
        or json.dumps(str(state))[1:-1] in json.dumps(replay)
    ):
        raise AcceptanceError("installed detection-quality review did not safely resume saved fixture receipts")


def _assert_skill_tree(root: Path, client: str, expected: set[str]) -> list[Path]:
    paths = root / (".agents/skills" if client == "codex" else ".opencode/skills")
    discovered = {path.name for path in paths.iterdir() if path.is_dir() and not path.is_symlink()}
    if discovered != expected:
        raise AcceptanceError(f"{client} discovery mismatch: expected {len(expected)}, found {len(discovered)}")
    launchers: list[Path] = []
    for name in sorted(expected):
        skill = paths / name
        manifest = skill / "SKILL.md"
        launcher = skill / "scripts" / "run.py"
        if not manifest.is_file() or not launcher.is_file() or manifest.is_symlink() or launcher.is_symlink():
            raise AcceptanceError(f"{client} copied an unsafe or incomplete skill: {name}")
        launchers.append(launcher)
    return launchers


def _install_and_playback(cops: Path, python: Path, cwd: Path, client: str, target: Path, expected: set[str]) -> int:
    result = _require_success(
        [str(cops), "install-skills", "--client", client, "--root", str(target), "--json"], cwd=cwd
    )
    try:
        report = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise AcceptanceError(f"{client} installer did not return JSON") from error
    if set(report.get("skills", [])) != expected:
        raise AcceptanceError(f"{client} installer reported an incomplete skill set")
    actions = 0
    for launcher in _assert_skill_tree(target, client, expected):
        _require_success([str(python), "-I", str(launcher), "--help"], cwd=target)
        _require_success([str(python), "-I", str(launcher), "demo"], cwd=target)
        actions += 2
    return actions


def _installed_asset_root(python: Path, cwd: Path) -> Path:
    """Return the wheel's private asset root without importing the checkout."""

    script = "from pathlib import Path; import cops; print(Path(cops.__file__).resolve().parent / '_bundle')"
    result = _require_success([str(python), "-I", "-c", script], cwd=cwd)
    root = Path(result.stdout.strip())
    if not root.is_dir():
        raise AcceptanceError("installed wheel has no private offline asset root")
    return root


def _assert_report_exports(cops: Path, assets: Path, cwd: Path) -> None:
    """Exercise the retained local detection review and report export flows."""

    outputs = cwd / "reports"
    outputs.mkdir()
    cases = (
        (
            "detection-validate",
            assets / "cops/contracts/fixtures/valid_detection_validation_outcomes.json",
            outputs / "detection.json",
            outputs / "detection.md",
        ),
        (
            "report",
            assets / "cops/contracts/fixtures/valid_assessment_input.json",
            outputs / "assessment.json",
            outputs / "assessment.md",
        ),
    )
    for command, fixture, json_output, markdown_output in cases:
        if not fixture.is_file() or fixture.is_symlink():
            raise AcceptanceError(f"installed wheel is missing retained fixture: {fixture.name}")
        _require_success(
            [
                str(cops),
                "engagement",
                command,
                "--input",
                str(fixture),
                "--json-output",
                str(json_output),
                "--markdown-output",
                str(markdown_output),
            ],
            cwd=cwd,
        )
        for output in (json_output, markdown_output):
            if not output.is_file() or output.is_symlink() or output.stat().st_size == 0:
                raise AcceptanceError(f"{command} did not create a nonempty private report")


def _installed_skill_names(python: Path, cwd: Path) -> set[str]:
    script = "import json; from cops.skill_install import SKILLS; print(json.dumps(sorted(s.name for s in SKILLS)))"
    result = _require_success([str(python), "-I", "-c", script], cwd=cwd)
    try:
        names = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise AcceptanceError("installed skill manifest is not valid JSON") from error
    if not isinstance(names, list) or not all(isinstance(name, str) for name in names):
        raise AcceptanceError("installed skill manifest has an invalid shape")
    return set(names)


def check(wheel_directory: Path) -> dict[str, object]:
    """Run a portable, entirely local wheel-plus-copied-pack acceptance check."""

    wheel = _wheel_from(wheel_directory)
    with tempfile.TemporaryDirectory(prefix="cops-wheel-acceptance-") as temporary:
        work = Path(temporary)
        run_root = work / "outside-checkout"
        run_root.mkdir()
        venv = work / "venv"
        _require_success([sys.executable, "-m", "venv", str(venv)], cwd=run_root)
        python = _venv_executable(venv, "python")
        _require_success([str(python), "-m", "pip", "install", "--no-index", "--no-deps", str(wheel)], cwd=run_root)
        cops = _venv_executable(venv, "cops")
        help_result = _require_success([str(cops), "--help"], cwd=run_root)
        if "install-skills" not in help_result.stdout:
            raise AcceptanceError("installed wheel console script lacks install-skills")
        _assert_diagnostic(cops, run_root)
        _assert_retired_rejection(cops, run_root)
        _assert_detection_quality_review(cops, run_root, work / "state")
        run_store_result = "not exercised: POSIX no-follow directory access unavailable"
        if os.name == "posix" and hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY"):
            _require_success(
                [
                    str(python),
                    "-I",
                    str(Path(__file__).with_name("installed_orchestration_store_smoke.py")),
                    str(work / "run-store"),
                ],
                cwd=run_root,
            )
            run_store_result = "installed create, append, reopen and schemas verified"
        assets = _installed_asset_root(python, run_root)
        _assert_report_exports(cops, assets, run_root)
        expected = _installed_skill_names(python, run_root)
        if len(expected) != 38:
            raise AcceptanceError(f"expected exactly 38 retained Phase 1 skills, found {len(expected)}")
        actions = sum(
            _install_and_playback(cops, python, run_root, client, work / client, expected)
            for client in ("codex", "opencode")
        )
    return {
        "wheel": wheel.name,
        "installed_console_help": True,
        "offline_diagnostics": "sentinel-hunt-workbench ready",
        "detection_quality_review": "installed run and resume verified",
        "orchestration_run_store": run_store_result,
        "local_detection_review": True,
        "local_report_export": True,
        "retired_execution_rejected": True,
        "clients": ["codex", "opencode"],
        "skill_count_per_client": len(expected),
        "launcher_actions": actions,
        "network_or_host_service": "not invoked",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wheel-dir", type=Path, default=Path("dist"))
    args = parser.parse_args(argv)
    try:
        report = check(args.wheel_dir.resolve())
    except (AcceptanceError, OSError, subprocess.TimeoutExpired) as error:
        print(f"offline wheel acceptance failed: {error}", file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Build COPS wheels with only declared offline pack source inputs."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from collections.abc import Iterable
from pathlib import Path

from setuptools import setup
from setuptools.command.build_py import build_py as _build_py
from setuptools.command.sdist import sdist as _sdist

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
_IGNORED_PARTS = {".git", "__pycache__", ".pytest_cache", "tests"}
_IGNORED_SUFFIXES = {".pyc", ".pyo"}
_DIAGNOSTIC_PACKAGE = Path("plugins/detection-hunting/sentinel-hunt-workbench")
_DIAGNOSTIC_FILES = ("plugin.json", "README.md", "docs/PLAYBOOK.md", "scripts/validate_package.py")
_DETECTION_QUALITY_PACKAGE = Path("plugins/detection-hunting/detection-quality-workbench")
_DETECTION_QUALITY_RUNTIME = (
    "skills/detection-quality-review/SKILL.md",
    "schemas/report.schema.json",
    "detectionquality",
    "rules",
    "fixtures",
)
_RUNTIME_FIXTURES = (
    "cops/contracts/fixtures/valid_assessment_input.json",
    "cops/contracts/fixtures/valid_detection_validation_outcomes.json",
)
_AUDIT_FILES = (
    "catalog/plugins.json",
    "catalog/scenarios.json",
    "catalog/attack_reference.json",
    "catalog/attack_coverage.json",
    "catalog/schemas",
    "agents/registry.json",
)


def _tracked_files() -> set[Path] | None:
    """Return tracked repository files, or ``None`` for an unpacked sdist."""

    try:
        result = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True)
    except OSError, subprocess.CalledProcessError:
        return None
    return {Path(value.decode("utf-8")) for value in result.stdout.split(b"\0") if value}


def _regular_files(path: Path, tracked: set[Path] | None) -> Iterable[Path]:
    """Yield declared regular, tracked files without following links or caches."""

    if path.is_symlink() or not path.exists():
        raise RuntimeError(f"declared pack input is missing or linked: {path.relative_to(ROOT)}")
    candidates = [path] if path.is_file() else sorted(path.rglob("*"))
    found = False
    for candidate in candidates:
        relative = candidate.relative_to(ROOT)
        if candidate.is_symlink():
            raise RuntimeError(f"declared pack input is linked: {relative}")
        if (
            _IGNORED_PARTS.intersection(relative.parts) and not path.is_file()
        ) or candidate.suffix in _IGNORED_SUFFIXES:
            continue
        if not candidate.is_file() or (tracked is not None and relative not in tracked):
            continue
        found = True
        yield relative
    if path.is_file() and not found:
        raise RuntimeError(f"declared pack file is not a tracked source input: {path.relative_to(ROOT)}")


def _declared_bundle_files() -> tuple[Path, ...]:
    """Compute the installer graph; never bulk-copy product source trees."""

    from cops.skill_install import SKILLS

    tracked = _tracked_files()
    requested = [Path(value) for value in (*_AUDIT_FILES, *_RUNTIME_FIXTURES)]
    index = json.loads((ROOT / "catalog/plugins.json").read_text(encoding="utf-8"))
    coverage = json.loads((ROOT / "catalog/attack_coverage.json").read_text(encoding="utf-8"))
    requested.extend(Path(plugin["path"]) / "package.json" for plugin in index["plugins"])
    requested.extend(
        Path(fixture)
        for mapping in coverage["mappings"]
        if isinstance(fixture := mapping.get("validation_fixture"), str)
    )
    requested.extend(_DIAGNOSTIC_PACKAGE / value for value in _DIAGNOSTIC_FILES)
    # This native command is also a copied Phase 1 skill, but keep its command
    # runtime explicit: ``cops run detection-quality-review`` must work from an
    # installed wheel even if the installer manifest later changes.
    requested.extend(_DETECTION_QUALITY_PACKAGE / value for value in _DETECTION_QUALITY_RUNTIME)
    for spec in SKILLS:
        package = Path("plugins") / spec.category / spec.plugin_id
        requested.append(package / "skills" / spec.source_skill / "SKILL.md")
        requested.extend(package / asset for asset in spec.assets)
        requested.extend(Path(source) for source in spec.extra_assets)

    selected: set[Path] = set()
    for relative in requested:
        if relative.is_absolute() or ".." in relative.parts:
            raise RuntimeError(f"unsafe declared pack input: {relative}")
        selected.update(_regular_files(ROOT / relative, tracked))
    return tuple(sorted(selected))


def _copy_bundle(destination: Path) -> None:
    """Copy exactly the declared graph into the installed immutable bundle."""

    if destination.exists():
        shutil.rmtree(destination)
    for relative in _declared_bundle_files():
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / relative, target, follow_symlinks=False)


class build_py(_build_py):
    """Place the explicit source graph beside the installed package."""

    def run(self) -> None:
        super().run()
        _copy_bundle(Path(self.build_lib) / "cops" / "_bundle")

    def get_outputs(self, include_bytecode: int = 1) -> list[str]:
        outputs = super().get_outputs(include_bytecode=include_bytecode)
        bundle = Path(self.build_lib) / "cops" / "_bundle"
        if bundle.is_dir():
            outputs.extend(str(path) for path in bundle.rglob("*") if path.is_file())
        return outputs


class sdist(_sdist):
    """Include the same declared source graph so sdist and wheel agree."""

    def make_release_tree(self, base_dir: str, files: list[str]) -> None:
        declared = [str(path) for path in _declared_bundle_files()]
        super().make_release_tree(base_dir, sorted(set(files).union(declared)))


setup(cmdclass={"build_py": build_py, "sdist": sdist})

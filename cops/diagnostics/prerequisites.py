"""Platform and version prerequisites for offline tools."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

VERSION_PATTERN = re.compile(r"^(\d+)(?:\.(\d+))?(?:\.(\d+))?")


@dataclass(frozen=True)
class TestedMatrix:
    """Retained offline host prerequisites; no laboratory or live-tool readiness."""

    supported_os: tuple[str, ...] = ("linux", "darwin", "windows")
    supported_distributions: tuple[str, ...] = ("ubuntu", "debian", "alpine", "darwin", "macos", "windows")
    supported_architectures: tuple[str, ...] = ("x86_64", "aarch64", "arm64")
    # Windows qualification covers x64; ARM64/32-bit Windows remain unqualified.
    supported_windows_architectures: tuple[str, ...] = ("amd64", "x86_64")
    tool_minimum_versions: dict[str, str] = field(default_factory=lambda: {"python3": "3.14.0"})


def parse_version_tuple(version_str: str) -> tuple[int, ...]:
    """Parse a semantic or dotted version string into an integer tuple for comparison."""
    clean = version_str.strip().lstrip("vV")
    # Strip any suffix like -rc1 or +build
    clean = re.split(r"[-+]", clean)[0]
    parts: list[int] = []
    for part in clean.split("."):
        try:
            parts.append(int(part))
        except ValueError:
            break
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts[:3])


def version_ge(actual: str, minimum: str) -> bool:
    """Return True if actual version is greater than or equal to minimum version."""
    return parse_version_tuple(actual) >= parse_version_tuple(minimum)

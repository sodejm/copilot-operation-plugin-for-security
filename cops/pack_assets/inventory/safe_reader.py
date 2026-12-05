"""Small shared CLI for installed, offline evidence readers."""

from __future__ import annotations

import argparse
import json
import stat
from collections.abc import Callable
from pathlib import Path
from typing import Any

MAX_INPUT_BYTES = 262_144


def read_document(path: Path) -> dict[str, Any]:
    """Read one bounded local JSON object without exposing parse details."""
    try:
        if not stat.S_ISREG(path.stat().st_mode):
            raise ValueError
        with path.open("rb") as handle:
            raw = handle.read(MAX_INPUT_BYTES + 1)
        if len(raw) > MAX_INPUT_BYTES:
            raise ValueError
        value = json.loads(raw.decode("utf-8"))
    except OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError:
        raise ValueError("invalid local evidence document") from None
    if not isinstance(value, dict):
        raise ValueError("invalid local evidence document")
    return value


def run(source_skill: str, summarize: Callable[[dict[str, Any]], dict[str, Any]], fixture: Path) -> int:
    parser = argparse.ArgumentParser(description="Summarize a local JSON evidence export only")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("demo", help="summarize the bundled synthetic fixture")
    review = sub.add_parser("review", help="summarize a user-selected local JSON file")
    review.add_argument("--input", type=Path, required=True, help="local JSON evidence file")
    args = parser.parse_args()
    try:
        value = read_document(fixture if args.command == "demo" else args.input)
        summary = summarize(value)
    except ValueError, TypeError, RecursionError, OverflowError:
        parser.error("invalid local evidence document")
    print(
        json.dumps(
            {
                "mode": "offline_defensive_evidence_review",
                "network_used": False,
                "source_skill": source_skill,
                "summary": summary,
            },
            sort_keys=True,
        )
    )
    return 0

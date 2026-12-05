"""Run a bounded review of a saved JSON object and print its aggregate result."""

import argparse
import json
import stat
import sys
from pathlib import Path

MAX_BYTES = 1024 * 1024


def run(description, summarize):
    parser = argparse.ArgumentParser(description=description, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("demo", help="review the bundled synthetic example")
    review = commands.add_parser("review", help="review a saved local JSON file")
    review.add_argument("--input", required=True, type=Path)
    args = parser.parse_args()
    source = args.input if args.command == "review" else Path(__file__).with_name("fixture.json")
    try:
        metadata = source.stat()
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_BYTES:
            raise ValueError
        with source.open("rb") as handle:
            data = handle.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise ValueError
        document = json.loads(data)
        if not isinstance(document, dict):
            raise ValueError
        result = summarize(document)
    except OSError, ValueError, TypeError, RecursionError, OverflowError:
        print("Cannot review input. Supply a supported local JSON object of at most 1 MiB.", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0

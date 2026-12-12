"""Create a native assessment report from supplied governance evidence."""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "vendor" / "runtime"))
from cops.assessments.__main__ import add_report_arguments, command_report  # noqa: E402

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    add_report_arguments(parser, fixed_capability="compliance_evidence")
    args = sys.argv[1:]
    if args[:1] == ["compliance_evidence"]:
        args = args[1:]
    raise SystemExit(command_report(parser.parse_args(args)))

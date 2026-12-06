#!/usr/bin/env python3
"""Validate historical JSON inspection; never load the retired engine."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("historical_fixture_demo", ROOT / "scripts/demo.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
first = module.inspect_fixture()
assert first == module.inspect_fixture()
assert first["included_target_count"] == 2 and first["excluded_target_count"] == 2
assert first["execution_supported"] is False and first["network_requests"] == 0
assert not (ROOT / "offensive_engagement_workbench/core.py").exists()
print(json.dumps({"status": "passed", "mode": "historical-inspection", "checks": 4}))

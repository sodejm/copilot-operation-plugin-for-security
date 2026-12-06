"""Integrity checks for the pinned historical protocol-topic reconciliation."""

from __future__ import annotations

import hashlib
import json
import unittest
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "catalog" / "protocol-topics.json"


class TestProtocolTopicReconciliation(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))

    def test_pinned_inventory_is_complete_and_stable(self) -> None:
        source = self.manifest["source"]
        self.assertEqual(source["repository"], "https://github.com/gunyakit/command-cheatsheet")
        self.assertEqual(source["revision"], "4c118399602212f205c91e8f01e418e226fa320c")
        self.assertEqual(source["topic_directory"], "1.Scanning/IT-Ports")
        paths = [topic["source_path"] for topic in self.manifest["topics"]]
        self.assertEqual(len(paths), 70)
        self.assertEqual(paths, sorted(set(paths)))
        self.assertTrue(all(path.startswith("1.Scanning/IT-Ports/") and path.endswith(".md") for path in paths))
        digest = hashlib.sha256(("\n".join(paths) + "\n").encode("utf-8")).hexdigest()
        self.assertEqual(digest, source["sorted_paths_sha256"])
        self.assertEqual(digest, "cec7246d3a2117680b3f550d40a0ac659a12b24597262f275ca82c5c7bf86c9e")

    def test_current_protocol_assessment_is_withdrawn(self) -> None:
        counts = Counter(topic["coverage_status"] for topic in self.manifest["topics"])
        self.assertEqual(counts, {"retired_offline_model": 62, "environment_limit": 8})
        for topic in self.manifest["topics"]:
            with self.subTest(topic=topic["source_path"]):
                self.assertEqual(topic["technique_applicability"], "not_supported")
                self.assertEqual(topic["source_tool_maintenance"], "not_assessed")
                for field in ("collector", "service_type", "evidence_test", "limitation"):
                    self.assertNotIn(field, topic)
                historical = topic["historical_coverage"]
                self.assertEqual(historical["technique_applicability"], "conditional_requires_lab")
                if topic["coverage_status"] == "environment_limit":
                    self.assertEqual(historical["coverage_status"], "environment_limit")
                    self.assertTrue(historical["limitation"])
                    self.assertNotIn("evidence_test", historical)
                else:
                    self.assertEqual(historical["coverage_status"], "offline_model")

    def test_historical_mapping_is_preserved_under_pinned_provenance(self) -> None:
        self.assertEqual(self.manifest["schema_version"], 2)
        provenance = self.manifest["historical_provenance"]
        self.assertEqual(provenance["source_revision"], "9193b9fddc0202e7a1e6832c5ec232c88bddec1e")
        self.assertEqual(provenance["retirement_decision"], "docs/decisions/0002-lab-engine-retirement.md")
        self.assertTrue((ROOT / provenance["retirement_decision"]).is_file())
        original_topics = [
            {
                "source_path": topic["source_path"],
                "source_tool_maintenance": topic["source_tool_maintenance"],
                **topic["historical_coverage"],
            }
            for topic in self.manifest["topics"]
        ]
        digest = hashlib.sha256(
            json.dumps(original_topics, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        self.assertEqual(digest, provenance["topics_sha256"])
        self.assertEqual(digest, "36b52fa9164ff77e3e599291f7f10a6716abf98d37eccb099cbb300e057771de")

    def test_all_62_archived_test_references_remain_historical(self) -> None:
        references = [
            topic["historical_coverage"]["evidence_test"]
            for topic in self.manifest["topics"]
            if topic["coverage_status"] == "retired_offline_model"
        ]
        self.assertEqual(len(references), 62)
        self.assertEqual(
            {reference.split("::")[0] for reference in references},
            {
                "tests/test_data_services.py",
                "tests/test_developer_services.py",
                "tests/test_infrastructure_services.py",
                "tests/test_legacy_services.py",
                "tests/test_messaging_services.py",
                "tests/test_remote_file_print_services.py",
            },
        )
        for reference in references:
            with self.subTest(reference=reference):
                self.assertRegex(reference, r"^tests/test_[a-z_]+\.py::Test\w+::test_\w+$")

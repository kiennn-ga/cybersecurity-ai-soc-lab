"""Week 9: prepare_external.py turns an OTRF archive into ingestable JSONL, guarded by the manifest."""

import csv
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import zipfile

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("prepare_external", ROOT / "evaluation" / "prepare_external.py")
prep = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prep)

EVENTS = [
    {"EventID": 10, "Hostname": "WS01.corp", "Channel": "Microsoft-Windows-Sysmon/Operational",
     "UtcTime": "2020-10-18 19:50:09.123", "SourceImage": "C:\\Windows\\System32\\rundll32.exe",
     "TargetImage": "C:\\Windows\\system32\\lsass.exe", "GrantedAccess": 5136, "Nested": {"a": 1}},
    {"EventID": "4698", "Hostname": "WS01.corp", "Channel": "Security",
     "@timestamp": "2020-10-18T19:50:10.000Z", "EventTime": "2020-10-18 15:50:10", "TaskName": "\\T"},
    {"EventID": 4688, "Hostname": "WS01.corp", "Channel": "Security", "EventTime": "2020-10-18 15:50:11"},
]


class AdaptTests(unittest.TestCase):
    def test_fields_epoch_and_granted_access(self):
        first = prep.adapt_event(EVENTS[0], 1, "SDWIN-201018195009")
        self.assertEqual(first["EventCode"], 10)
        self.assertEqual(first["GrantedAccess"], "0x1410")
        self.assertNotIn("Nested", first)
        self.assertEqual(first["timestamp_source_field"], "UtcTime")
        self.assertEqual(first["dataset_id"], "SDWIN-201018195009")
        second = prep.adapt_event(EVENTS[1], 2, "SDWIN-201018195009")
        self.assertEqual((second["EventCode"], second["timestamp_source_field"]), (4698, "@timestamp"))

    def test_naive_collector_time_is_not_guessed(self):
        third = prep.adapt_event(EVENTS[2], 3, "SDWIN-201018195009")
        self.assertIsNone(third["event_epoch"])

    def test_source_field_clash_is_refused(self):
        with self.assertRaises(ValueError):
            prep.adapt_event({"EventID": 1, "dataset_id": "x"}, 1, "SDWIN-201018195009")


class PrepareTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        cache = self.root / "evaluation" / "cache" / "otrf-SDWIN-201018195009"
        cache.mkdir(parents=True)
        self.archive = cache / "sample.zip"
        with zipfile.ZipFile(self.archive, "w") as zipped:
            zipped.writestr("sample.json", "\n".join(json.dumps(e) for e in EVENTS) + "\n")
        self.manifest = self.root / "evaluation" / "external_validation_manifest.csv"

    def tearDown(self):
        self.tmp.cleanup()

    def write_manifest(self, digest, use="formal_holdout"):
        with self.manifest.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=["dataset_id", "sample_path", "sha256", "intended_use", "target_rule"])
            writer.writeheader()
            writer.writerow(dict(dataset_id="SDWIN-201018195009", sample_path=self.archive.relative_to(self.root).as_posix(),
                                 sha256=digest, intended_use=use, target_rule="CD-001"))

    def run_prepare(self):
        with mock.patch.multiple(prep, ROOT=self.root, MANIFEST=self.manifest,
                                 REPORTS=self.root / "evaluation" / "external_reports"):
            return prep.prepare("SDWIN-201018195009")

    def test_counts_and_report(self):
        self.write_manifest(hashlib.sha256(self.archive.read_bytes()).hexdigest())
        report = self.run_prepare()
        self.assertEqual(report["events"], 3)
        self.assertEqual(report["missing_fields"], {"event_epoch": 1})
        out = self.root / report["normalized_file"]
        self.assertEqual(len(out.read_bytes().splitlines()), 3)
        self.assertEqual(report["normalized_sha256"], hashlib.sha256(out.read_bytes()).hexdigest())
        self.assertTrue((self.root / "evaluation" / "external_reports" / "SDWIN-201018195009-prepare.json").is_file())

    def test_hash_mismatch_and_pilot_rows_are_refused(self):
        self.write_manifest("0" * 64)
        with self.assertRaises(ValueError):
            self.run_prepare()
        self.write_manifest(hashlib.sha256(self.archive.read_bytes()).hexdigest(), use="pilot")
        with self.assertRaises(ValueError):
            self.run_prepare()


if __name__ == "__main__":
    unittest.main()

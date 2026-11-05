"""Offline adapter and ingestion guard tests. No real HTTP or Splunk connection."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PILOT = load("pilot_otrf", "evaluation/pilot_otrf.py")
CLIENT = load("splunk_pilot_api", "evaluation/splunk_pilot_api.py")


class FakeAPI(CLIENT.PilotAPI):
    def __init__(self, exists=True, count=0):
        self.exists, self.count, self.calls = exists, count, []

    def index_exists(self):
        return self.exists

    def source_count(self):
        return self.count

    def request(self, path, values=None, raw=None, method=None):
        self.calls.append((path, values, raw, method))
        if path.startswith("/services/data/indexes?"):
            self.exists = True
        elif path.startswith("/services/receivers/stream?"):
            self.count = CLIENT.EXPECTED_EVENTS
        return b"{}"


class PilotAdapterTests(unittest.TestCase):
    def test_repeat_preparation_preserves_only_matching_live_evidence(self):
        report = {"archive_sha256": "a", "normalized_sha256": "b", "source_revision": "c",
                  "rules": {"catalog_sha256": "d"}, "splunk_status": "Chưa kiểm thử"}
        previous = {**report, "splunk_status": "PILOT_CHECKED", "splunk_verification": {"count": 2},
                    "retrieval_evidence": {"basis": "filesystem"}}
        PILOT.preserve_verification(report, previous)
        self.assertEqual(report["splunk_status"], "PILOT_CHECKED")
        self.assertEqual(report["retrieval_evidence"], {"basis": "filesystem"})
        changed = {**report, "normalized_sha256": "different", "splunk_status": "Chưa kiểm thử"}
        changed.pop("splunk_verification")
        changed.pop("retrieval_evidence")
        PILOT.preserve_verification(changed, previous)
        self.assertNotIn("splunk_verification", changed)

    def test_mapping_preserves_unknown_actor_and_does_not_copy_labels(self):
        source = {"EventID": 10, "Hostname": "SOURCE-HOST", "host": "collector-host",
                  "Channel": "Microsoft-Windows-Sysmon/Operational", "SourceImage": "fixture.exe",
                  "TargetImage": "lsass.exe", "GrantedAccess": 0x1410, "AccountName": "SYSTEM",
                  "UserID": "S-1-5-18", "UtcTime": "2020-08-07 14:32:18.896",
                  "Message": "not a detection field", "label": "attack", "technique": "T1003.001"}
        event = PILOT.adapt_event(source, 7, "a" * 64)
        self.assertEqual(event["EventCode"], 10)
        self.assertEqual(event["dataset_host"], "SOURCE-HOST")
        self.assertEqual(event["GrantedAccess"], "0x1410")
        self.assertNotIn("SourceUser", event)
        self.assertNotIn("User", event)
        self.assertEqual(event["event_account_name"], "SYSTEM")
        self.assertFalse({"label", "technique", "Message", "host"} & event.keys())
        self.assertEqual(event["source_line"], 7)
        self.assertIsInstance(event["event_epoch"], float)

    def test_timestamp_fallback_is_not_an_assumed_collector_timezone(self):
        self.assertEqual(PILOT.event_epoch({"EventTime": "2020-08-07 14:00:00"}), (None, None))
        value, field = PILOT.event_epoch({"UtcTime": "invalid", "@timestamp": "2020-08-07T14:00:00Z"})
        self.assertEqual(field, "@timestamp")
        self.assertEqual(value, 1596808800.0)
        self.assertIsNone(PILOT.adapt_event({"EventID": True}, 1, "a" * 64)["EventCode"])

    def test_zip_projection_and_traversal_rejection(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            archive = root / "source.zip"
            records = [{"EventID": 1, "Hostname": "host", "Channel": "Microsoft-Windows-Sysmon/Operational",
                        "UtcTime": "2020-08-07 14:00:00", "Image": "powershell.exe", "CommandLine": "Get-Date", "User": "fixture"},
                       {"EventID": 10, "Hostname": "host", "Channel": "Microsoft-Windows-Sysmon/Operational",
                        "UtcTime": "2020-08-07 14:00:01", "SourceImage": "source.exe", "TargetImage": "lsass.exe", "GrantedAccess": "0x1000"}]
            with zipfile.ZipFile(archive, "w") as zipped:
                zipped.writestr("events.json", "\n".join(map(json.dumps, records)) + "\n")
            with patch.object(PILOT, "ROOT", root), patch.object(PILOT, "ARCHIVE_SHA256", PILOT.sha256(archive)):
                report = PILOT.prepare_archive(archive, root / "projection")
            self.assertEqual(report["records"], 2)
            self.assertEqual(report["sysmon_candidate_input_counts"], {"1": 1, "10": 1})
            self.assertEqual(report["missing_fields"]["sysmon_10:SourceUser"], 1)
            with zipfile.ZipFile(archive, "w") as zipped:
                zipped.writestr("../outside.json", "{}\n")
            with patch.object(PILOT, "ARCHIVE_SHA256", PILOT.sha256(archive)), self.assertRaises(ValueError):
                PILOT.prepare_archive(archive, root / "bad-projection")
            self.assertFalse((root / "outside.json").exists())
            with patch.object(PILOT, "ARCHIVE_SHA256", "0" * 64), self.assertRaises(ValueError):
                PILOT.prepare_archive(archive, root / "wrong-hash")

    def test_external_wrapper_keeps_frozen_detection_pipeline(self):
        source = (ROOT / "splunk-config/queries/credential_dumping_candidate.spl").read_text(encoding="utf-8")
        pipeline = source.split("\n", 1)[1].strip()
        wrapper = (ROOT / "splunk-config/queries/external_pilot_credential.spl").read_text(encoding="utf-8")
        self.assertEqual(wrapper.count(pipeline), 1)
        self.assertTrue(wrapper.startswith('index=external_validation source="otrf_'))
        self.assertIn('dataset_channel="Microsoft-Windows-Sysmon/Operational"', wrapper)
        self.assertNotIn("\n| spath\n", wrapper)  # _json already extracts the flat fields.
        self.assertEqual(PILOT.verify_rule_snapshot()["verified_files"], 10)


class IngestGuardTests(unittest.TestCase):
    def test_hash_mismatch_has_no_index_mutation(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp, "input.jsonl")
            path.write_text("{}\n", encoding="utf-8")
            api = FakeAPI(exists=False)
            with self.assertRaises(ValueError):
                api.ingest(path)
            self.assertEqual(api.calls, [])

    def test_one_ingest_external_only_and_second_call_does_not_reupload(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp, "input.jsonl")
            data = b'{"record":1}\n{"record":2}\n'
            path.write_bytes(data)
            api = FakeAPI(exists=False)
            with patch.object(CLIENT, "EXPECTED_SHA256", hashlib.sha256(data).hexdigest()), \
                    patch.object(CLIENT, "EXPECTED_EVENTS", 2), patch.object(CLIENT, "LEDGER", Path(temp, "ledger.json")):
                self.assertEqual(api.ingest(path)["outcome"], "INGEST_COUNT_CONFIRMED")
                self.assertEqual(api.ingest(path)["outcome"], "ALREADY_PRESENT_NO_REUPLOAD")
            writes = [call for call in api.calls if call[0].startswith("/services/receivers/stream?")]
            self.assertEqual(len(writes), 1)
            self.assertIn("index=external_validation", writes[0][0])
            self.assertEqual(api.calls[0][1]["name"], "external_validation")
            self.assertTrue(all("windows_security" not in call[0] for call in api.calls))

    def test_partial_source_and_reserved_attempt_do_not_resend(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp, "input.jsonl")
            data = b"{}\n{}\n"
            path.write_bytes(data)
            ledger = Path(temp, "ledger.json")
            with patch.object(CLIENT, "EXPECTED_SHA256", hashlib.sha256(data).hexdigest()), \
                    patch.object(CLIENT, "EXPECTED_EVENTS", 2), patch.object(CLIENT, "LEDGER", ledger):
                api = FakeAPI(count=1)
                with self.assertRaises(ValueError):
                    api.ingest(path)
                self.assertEqual(api.calls, [])
                ledger.write_text("reserved", encoding="utf-8")
                api = FakeAPI(count=0)
                with self.assertRaises(ValueError):
                    api.ingest(path)
                self.assertEqual(api.calls, [])


if __name__ == "__main__":
    unittest.main()

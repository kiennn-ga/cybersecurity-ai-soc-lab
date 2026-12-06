"""Week 8: alert set builder searches holdout in aligned 5-minute slices (protocol 5.8)."""

import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "evaluation"))
try:
    import build_alert_set as builder
finally:
    del sys.path[0]

T0 = builder.to_epoch("2027-01-15T08:00:00Z")


class WindowTests(unittest.TestCase):
    def test_zero_keeps_one_window(self):
        self.assertEqual(builder.windows(T0 + 17, T0 + 999, 0), [(T0 + 17, T0 + 999)])

    def test_slices_are_aligned_consecutive_and_cover_the_range(self):
        slices = builder.windows(T0, T0 + 900, 300)
        self.assertEqual(slices, [(T0, T0 + 300), (T0 + 300, T0 + 600), (T0 + 600, T0 + 900)])

    def test_unaligned_ends_are_refused(self):
        with self.assertRaises(SystemExit):
            builder.windows(T0 + 60, T0 + 900, 300)
        with self.assertRaises(SystemExit):
            builder.windows(T0, T0 + 901, 300)


class MainTests(unittest.TestCase):
    def test_each_rule_runs_once_per_slice_and_meta_records_it(self):
        calls = []

        def detect(client, env, rule, earliest, latest):
            calls.append((rule, earliest, latest))
            return [{"rule_id": rule, "_time": str(earliest + 1), "event_key": f"v1:{rule}:{earliest}", "host": "h"}]

        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(builder, "OUT_DIR", Path(tmp)), \
                patch.object(builder, "ROOT", Path(tmp)), \
                patch.object(builder, "load_env", return_value={}), \
                patch.object(builder, "_ssl_context", return_value=None), \
                patch.object(builder.httpx2, "Client"), \
                patch.object(builder, "run_detection", side_effect=detect), \
                patch("builtins.print"):
            code = builder.main(["--name", "holdout", "--slice-minutes", "5",
                                 "--earliest", "2027-01-15T08:00:00Z", "--latest", "2027-01-15T08:10:00Z"])
            lines = (Path(tmp) / "alerts-holdout.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertEqual(code, 0)
        self.assertEqual(len(calls), 2 * len(builder.RULES))
        self.assertEqual({(e, l) for _, e, l in calls}, {(T0, T0 + 300), (T0 + 300, T0 + 600)})
        meta = json.loads(lines[0])["_meta"]
        self.assertEqual((meta["slice_minutes"], meta["slices"], meta["alerts"]), (5, 2, 8))


if __name__ == "__main__":
    unittest.main()

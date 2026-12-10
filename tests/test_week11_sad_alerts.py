"""Week 11: routing and triage selection of build_external_alerts_sad.py, offline."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "evaluation"))
import build_alert_set as bas  # noqa: E402
import build_external_alerts_sad as sad  # noqa: E402


class Routing(unittest.TestCase):
    def test_only_the_source_line_changes(self):
        for rule in bas.RULES:
            frozen = (bas.SEARCHES / f"{rule}.spl").read_text(encoding="utf-8").strip().splitlines()
            spl = sad.external_spl(rule, "SAD-T1105-x")
            self.assertTrue(spl.startswith('search index=external_validation sourcetype=sad_json dataset_id="SAD-T1105-x"'))
            self.assertTrue(spl.endswith("\n".join(frozen[1:])))
            self.assertIn("| search " + sad.re.sub(r"\bindex=", "idx=", frozen[0]), spl)


class Selection(unittest.TestCase):
    def test_cap_time_then_event_key(self):
        alerts = [{"_time": str(t), "event_key": k} for t, k in
                  [(5, "a"), (1, "z"), (1, "b"), (9, "c"), (3, "d"), (2, "e"), (7, "f")]]
        self.assertEqual(sad.select_for_triage(alerts, list(range(7))), [2, 1, 5, 4, 0])
        self.assertEqual(sad.select_for_triage(alerts, [3, 6]), [6, 3])
        self.assertEqual(sad.select_for_triage(alerts, []), [])


if __name__ == "__main__":
    unittest.main()

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "evaluation"))

from score_external_sad import parse_ids, technique_hits  # noqa: E402


class TechniqueRuleTest(unittest.TestCase):
    """docs/ke-hoach-tuan-9-10.md 2.3."""

    def test_table(self):
        key = ["T1003.001"]
        self.assertEqual(technique_hits(["T1003.001"], key), (True, True))
        self.assertEqual(technique_hits(["T1003"], key), (False, True))
        self.assertEqual(technique_hits(["T1003.002"], key), (False, True))
        self.assertEqual(technique_hits(["T1059.001"], key), (False, False))
        self.assertEqual(technique_hits([], key), (False, False))

    def test_two_answers_any_counts(self):
        self.assertEqual(technique_hits(["T1105"], parse_ids("T1059.001;T1105")), (True, True))

    def test_parse_ids(self):
        self.assertEqual(parse_ids(" t1059.001; T1105 ,"), ["T1059.001", "T1105"])
        self.assertEqual(parse_ids(""), [])


if __name__ == "__main__":
    unittest.main()

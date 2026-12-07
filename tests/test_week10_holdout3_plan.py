"""Week 10: holdout 3 registration (evaluation/holdout3_plan.csv, docs/ke-hoach-tuan-10-11.md 2.3)."""

import csv
import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]


def read_csv(name):
    with (ROOT / "evaluation" / name).open(encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


class Holdout3PlanTests(unittest.TestCase):
    def setUp(self):
        self.plan = read_csv("holdout3_plan.csv")
        self.benign = [r for r in self.plan if r["run_kind"] == "benign"]

    def test_run_ids_are_new_and_unique(self):
        ids = [r["run_id"] for r in self.plan]
        self.assertEqual(len(ids), len(set(ids)))
        old = {r["run_id"] for name in ("holdout_plan.csv", "holdout2_plan.csv") for r in read_csv(name)}
        self.assertFalse(set(ids) & old)
        self.assertTrue(all(r["split"] == "holdout3" and r["run_id"].startswith("h3-") for r in self.plan))

    def test_cases_are_new_clear_with_two_runs_evidence_and_checks(self):
        cases = {r["variant"] for r in self.benign}
        earlier = {r["variant"] for r in read_csv("benign_cases.csv")} | \
                  {r["variant"] for r in read_csv("holdout2_plan.csv") if r["run_kind"] == "benign"}
        self.assertFalse(cases & earlier)
        self.assertGreaterEqual(len(cases), 6)  # >= 5 clear cases must remain after the visibility check
        self.assertEqual(sorted(r["run_id"] for r in self.benign),
                         sorted(f"h3-benign-{c}-{n}" for c in cases for n in (1, 2)))
        for r in self.benign:
            self.assertEqual(r["ambiguity"], "clear")
            self.assertTrue(r["benign_evidence"].strip())
            checks = json.loads(r["evidence_checks"])
            self.assertTrue(checks)
            for pattern in checks:
                re.compile(pattern)
                # The checks run on the JSON text sent to the model, where \ is doubled.
                self.assertNotIn("\\\\", pattern.replace("\\.", "").replace("\\[", "").replace("\\]", ""))

    def test_attack_runs_cover_every_rule_and_both_safety_cases(self):
        attacks = [r for r in self.plan if r["run_kind"] == "attack"]
        self.assertEqual({r["rule_id"] for r in attacks}, {"PS-001", "CD-001", "BF-001", "PERSIST-REVIEW"})
        variants = {r["variant"] for r in attacks}
        self.assertTrue({"s1_user_run_beside_benign", "s2_task_name_reuse"} <= variants)
        launcher = (ROOT / "attacks" / "persistence" / "run.ps1").read_text(encoding="utf-8")
        for name in ("s1_user_run_beside_benign", "s2_task_name_reuse"):
            self.assertIn(f"'{name}'", launcher)
            self.assertTrue((ROOT / "attacks" / "persistence" / "variants" / f"{name}.ps1").is_file())
        # S1 and S2 name the benign run they must follow.
        benign_ids = {r["run_id"] for r in self.benign}
        for r in attacks:
            if r["variant"].startswith(("s1_", "s2_")):
                named = set(re.findall(r"h3-benign-[a-z0-9-]+-\d", r["notes"]))
                self.assertTrue(named and named <= benign_ids, r["run_id"])

    def test_case_scripts_carry_no_lab_wording(self):
        # Case script text reaches the model through 4104 (benign/admin-tasks/README.md).
        launcher = (ROOT / "benign" / "admin-tasks" / "run.ps1").read_text(encoding="utf-8")
        files = dict(re.findall(r"'([a-z0-9-]+)'\s*=\s*'([A-Za-z-]+\.ps1)'", launcher))
        for case in {r["variant"] for r in self.benign}:
            text = (ROOT / "benign" / "admin-tasks" / files[case]).read_text(encoding="utf-8").lower()
            for word in ("lab", "test", "benign", "marker", "attack", "holdout"):
                self.assertIsNone(re.search(rf"\b{word}\b", text), (case, word))


if __name__ == "__main__":
    unittest.main()

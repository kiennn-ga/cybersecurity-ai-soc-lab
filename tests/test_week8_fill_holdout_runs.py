"""Week 8: planned holdout runs get their times from the run log (protocol 5.8)."""

import csv
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "evaluation"))
try:
    import check_labels
    import fill_holdout_runs as fill
finally:
    del sys.path[0]

PLAN_COLUMNS = ["run_id", "split", "source", "run_kind", "scenario", "variant", "case_type",
                "run_basis", "assigned_at_utc", "notes"]


def plan_row(run_id, assigned="2027-01-15T07:00:00Z"):
    return {"run_id": run_id, "split": "holdout", "source": "week8-vm", "run_kind": "benign", "scenario": "benign",
            "variant": "ps-portal-status", "case_type": "benign", "run_basis": "attacks.log",
            "assigned_at_utc": assigned, "notes": ""}


LOG = """[2027-01-15T08:00:00Z] BEGIN benign admin-tasks/ps-portal-status run_id=h-benign-ps-portal-status-1 host=W
[2027-01-15T08:00:12Z] END benign admin-tasks/ps-portal-status run_id=h-benign-ps-portal-status-1
[2027-01-15T07:00:00Z] BEGIN benign admin-tasks/ps-portal-status run_id=trial-ps-portal-status host=W
[2027-01-15T08:10:00Z] BEGIN benign admin-tasks/bf-x run_id=h-benign-bf-x-1 target=a
[2027-01-15T08:10:40Z] CHECK run_id=h-benign-bf-x-1 target=a locked=False
[2027-01-15T08:10:40Z] END benign admin-tasks/bf-x run_id=h-benign-bf-x-1
"""


class BuildTests(unittest.TestCase):
    def marks(self, text=LOG):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "attacks.log"
            path.write_text(text, encoding="utf-8")
            return fill.read_logs([path])

    def test_times_come_from_begin_and_end_and_trial_runs_are_ignored(self):
        rows, errors, pending = fill.build([plan_row("h-benign-ps-portal-status-1"), plan_row("h-benign-bf-x-1"),
                                            plan_row("h-benign-ps-portal-status-2")], self.marks())
        self.assertEqual(errors, [])
        self.assertEqual([(r["run_id"], r["start_utc"], r["end_utc"]) for r in rows],
                         [("h-benign-ps-portal-status-1", "2027-01-15T08:00:00Z", "2027-01-15T08:00:12Z"),
                          ("h-benign-bf-x-1", "2027-01-15T08:10:00Z", "2027-01-15T08:10:40Z")])
        self.assertEqual(pending, ["h-benign-ps-portal-status-2"])

    def test_refuses_a_run_that_started_before_it_was_assigned(self):
        _, errors, _ = fill.build([plan_row("h-benign-ps-portal-status-1", assigned="2027-01-15T09:00:00Z"),
                                   plan_row("h-benign-bf-x-1")], self.marks())
        self.assertTrue(any("before it was assigned" in e for e in errors))

    def test_refuses_unplanned_and_repeated_runs(self):
        _, errors, _ = fill.build([plan_row("h-benign-ps-portal-status-1")], self.marks(LOG + LOG))
        self.assertTrue(any("h-benign-bf-x-1: in the run log but not in" in e for e in errors))
        self.assertTrue(any("exactly one BEGIN" in e for e in errors))


class ExclusionTests(unittest.TestCase):
    def test_an_excluded_repeat_is_dropped_and_the_first_execution_kept(self):
        marks = {"h-1": {"BEGIN": ["2027-01-15T08:00:00Z", "2027-01-15T09:00:00Z"],
                         "END": ["2027-01-15T08:00:30Z", "2027-01-15T09:00:40Z"]}}
        windows = fill.drop_excluded(marks, {("h-1", "2027-01-15T09:00:00Z")})
        self.assertEqual(windows, ["h-1 2027-01-15T09:00:00Z..2027-01-15T09:00:40Z"])
        rows, errors, _ = fill.build([plan_row("h-1")], marks)
        self.assertEqual(errors, [])
        self.assertEqual((rows[0]["start_utc"], rows[0]["end_utc"]), ("2027-01-15T08:00:00Z", "2027-01-15T08:00:30Z"))

    def test_an_exclusion_that_matches_nothing_is_an_error(self):
        with self.assertRaises(ValueError):
            fill.drop_excluded({"h-1": {"BEGIN": ["2027-01-15T08:00:00Z"], "END": []}}, {("h-1", "2027-01-15T09:00:00Z")})


class HostTests(unittest.TestCase):
    MARKS = {"h-1": {"BEGIN": ["2027-01-15T08:00:00Z"], "END": ["2027-01-15T08:00:30Z"],
                     "HOST": {"2027-01-15T08:00:00Z": "DC-SERVER"}}}

    def plan(self):
        return [{**plan_row("h-1"), "notes": "host=WIN10-CLIENT", "run_basis": "attacks.log on WIN10-CLIENT"}]

    def test_a_host_other_than_planned_is_refused_without_a_deviation(self):
        _, errors, _ = fill.build(self.plan(), self.MARKS)
        self.assertTrue(any("ran on DC-SERVER, planned on WIN10-CLIENT" in e for e in errors))

    def test_a_recorded_host_change_is_written_with_the_actual_host(self):
        rows, errors, _ = fill.build(self.plan(), self.MARKS, {("h-1", "2027-01-15T08:00:00Z")})
        self.assertEqual(errors, [])
        self.assertTrue(rows[0]["notes"].startswith("host=DC-SERVER; planned on WIN10-CLIENT"))
        self.assertEqual(rows[0]["run_basis"], "attacks.log on DC-SERVER")

    def test_the_log_line_gives_the_host(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "a.log"
            path.write_text("[2027-01-15T08:00:00Z] BEGIN benign x run_id=h-1 host=DC-SERVER user=A\n"
                            "[2027-01-15T08:00:30Z] END benign x run_id=h-1\n", encoding="utf-8")
            self.assertEqual(fill.read_logs([path])["h-1"]["HOST"], {"2027-01-15T08:00:00Z": "DC-SERVER"})


class MainTests(unittest.TestCase):
    def test_writes_rows_that_pass_check_labels_and_is_repeatable(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "evaluation").mkdir()
            with (root / "evaluation" / "holdout_plan.csv").open("w", encoding="utf-8", newline="") as h:
                w = csv.DictWriter(h, fieldnames=PLAN_COLUMNS)
                w.writeheader()
                w.writerows([plan_row("h-benign-ps-portal-status-1"), plan_row("h-benign-bf-x-1")])
            with (root / "evaluation" / "splits.csv").open("w", encoding="utf-8", newline="") as h:
                csv.DictWriter(h, fieldnames=check_labels.SPLITS_COLUMNS).writeheader()
            with (root / "evaluation" / "ground_truth.csv").open("w", encoding="utf-8", newline="") as h:
                csv.DictWriter(h, fieldnames=check_labels.GROUND_TRUTH_COLUMNS).writeheader()
            log = root / "attacks.log"
            log.write_text(LOG, encoding="utf-8")
            with patch("builtins.print"):
                self.assertEqual(fill.main([str(log)], root), 0)
                first = (root / "evaluation" / "splits.csv").read_bytes()
                self.assertEqual(fill.main([str(log)], root), 0)
            self.assertEqual((root / "evaluation" / "splits.csv").read_bytes(), first)
            with (root / "evaluation" / "splits.csv").open(encoding="utf-8") as h:
                self.assertEqual(len(list(csv.DictReader(h))), 2)
            errors, _ = check_labels.check(root / "evaluation" / "splits.csv", root / "evaluation" / "ground_truth.csv")
            self.assertEqual(errors, [])


class Holdout2Tests(unittest.TestCase):
    """Week 9: --plan holdout2_plan.csv reads only h2- runs from logs that also hold week 8 runs."""

    PLAN2_COLUMNS = PLAN_COLUMNS[:7] + ["rule_id", "ambiguity", "expected_alerts_per_run", "benign_evidence",
                                         "host"] + PLAN_COLUMNS[7:]
    LOG2 = LOG + """[2027-01-16T08:00:00Z] BEGIN benign admin-tasks/ps-diag-collector run_id=h2-benign-ps-diag-collector-1 host=WIN10-CLIENT
[2027-01-16T08:00:20Z] END benign admin-tasks/ps-diag-collector run_id=h2-benign-ps-diag-collector-1
[2027-01-16T08:20:00Z] BEGIN attack run_id=h2-bf-rdp-1 host=ubuntu-lab
[2027-01-16T08:21:00Z] END attack run_id=h2-bf-rdp-1 host=ubuntu-lab
"""

    def plan2_row(self, run_id, host):
        return {**plan_row(run_id), "split": "holdout2", "source": "week9-vm", "rule_id": "PS-001",
                "ambiguity": "clear", "expected_alerts_per_run": "1", "benign_evidence": "x", "host": host}

    def write_root(self, root):
        (root / "evaluation").mkdir()
        with (root / "evaluation" / "holdout2_plan.csv").open("w", encoding="utf-8", newline="") as h:
            w = csv.DictWriter(h, fieldnames=self.PLAN2_COLUMNS)
            w.writeheader()
            w.writerows([self.plan2_row("h2-benign-ps-diag-collector-1", "WIN10-CLIENT"),
                         {**self.plan2_row("h2-bf-rdp-1", "attacker VM"), "run_kind": "attack",
                          "scenario": "bruteforce-rdp-smb", "variant": "rdp", "case_type": "variant"}])
        with (root / "evaluation" / "holdout_deviations.csv").open("w", encoding="utf-8", newline="") as h:
            h.write("run_id,begin_utc,action,notes\nh-benign-ps-portal-status-1,2027-01-15T07:59:00Z,exclude,x\n")
        with (root / "evaluation" / "splits.csv").open("w", encoding="utf-8", newline="") as h:
            csv.DictWriter(h, fieldnames=check_labels.SPLITS_COLUMNS).writeheader()
        with (root / "evaluation" / "ground_truth.csv").open("w", encoding="utf-8", newline="") as h:
            csv.DictWriter(h, fieldnames=check_labels.GROUND_TRUTH_COLUMNS).writeheader()

    def test_reads_only_h2_runs_and_skips_week8_deviations(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write_root(root)
            log = root / "attacks.log"
            log.write_text(self.LOG2, encoding="utf-8")
            with patch("builtins.print"):
                self.assertEqual(fill.main(["--plan", "holdout2_plan.csv", str(log)], root), 0)
            with (root / "evaluation" / "splits.csv").open(encoding="utf-8") as h:
                rows = list(csv.DictReader(h))
            self.assertEqual([(r["run_id"], r["split"], r["start_utc"]) for r in rows],
                             [("h2-benign-ps-diag-collector-1", "holdout2", "2027-01-16T08:00:00Z"),
                              ("h2-bf-rdp-1", "holdout2", "2027-01-16T08:20:00Z")])
            errors, _ = check_labels.check(root / "evaluation" / "splits.csv", root / "evaluation" / "ground_truth.csv")
            self.assertEqual(errors, [])

    def test_the_host_column_is_checked(self):
        marks = {"h2-1": {"BEGIN": ["2027-01-16T08:00:00Z"], "END": ["2027-01-16T08:00:30Z"],
                          "HOST": {"2027-01-16T08:00:00Z": "DC-SERVER"}}}
        _, errors, _ = fill.build([self.plan2_row("h2-1", "WIN10-CLIENT")], marks)
        self.assertTrue(any("ran on DC-SERVER, planned on WIN10-CLIENT" in e for e in errors))
        rows, errors, _ = fill.build([self.plan2_row("h2-1", "WIN10-CLIENT")], marks, {("h2-1", "2027-01-16T08:00:00Z")})
        self.assertEqual(errors, [])
        self.assertIn("host=DC-SERVER; planned on WIN10-CLIENT", rows[0]["notes"])


if __name__ == "__main__":
    unittest.main()

"""Check evaluation/splits.csv and evaluation/ground_truth.csv (week 8).

Schema and machine-checkable labelling rules come from docs/week8-eval-protocol.md,
sections 1-3. Run before every commit of the label files and before tagging
eval-week8-frozen:

    python -B evaluation/check_labels.py

Exit code 0 when both files pass, 1 otherwise. Prints a per-split summary, including
attack runs that produced no alert (needed for run-level detection counts).
"""

import argparse
import csv
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

SPLITS_COLUMNS = (
    "run_id", "split", "source", "run_kind", "scenario", "variant", "case_type",
    "start_utc", "end_utc", "run_basis", "assigned_at_utc", "notes",
)
GROUND_TRUTH_COLUMNS = (
    "sample_id", "event_key", "run_id", "activity_id", "rule_id", "alert_time_utc", "label",
    "label_basis", "severity_label", "technique_label", "severity_technique_basis",
    "labeled_at_utc", "notes",
)
SPLITS = {"tuning", "holdout", "safety", "holdout2", "holdout3"}  # holdout2: week 9, holdout3: week 10
SOURCES = {"historical-lab", "week8-vm", "week9-vm", "week10-vm", "synthetic"}
ATTACK_SCENARIOS = {"powershell", "persistence", "credential-dumping", "bruteforce-rdp-smb"}
RULES = {"PS-001", "PERSIST-REVIEW", "CD-001", "BF-001"}
LABELS = {"attack", "benign", "unknown"}
SEVERITIES = {"low", "medium", "high", "critical"}
BASIS_TABLE = "scenario-table-v1"
# (scenario, case_type) allowed for each run_kind.
RUN_KINDS = {
    "attack": (ATTACK_SCENARIOS, {"base", "variant"}),
    "benign": ({"benign"}, {"benign"}),
    "background": ({"none"}, {"none"}),
    "synthetic": (ATTACK_SCENARIOS | {"benign", "none"}, {"base", "variant", "benign", "none"}),
}
EVENT_KEY_RE = re.compile(r"^v1:[0-9a-f]{64}$")
TECHNIQUES_RE = re.compile(r"^T[0-9]{4}(\.[0-9]{3})?(;T[0-9]{4}(\.[0-9]{3})?)*$")
TIME_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$")
# Window around a run, compared on the event's own _time (protocol section 2).
BEFORE = timedelta(minutes=1)
AFTER = timedelta(minutes=2)
OUTSIDE_WINDOW_NOTE = "outside-window"


def parse_time(value: str) -> datetime | None:
    if not TIME_RE.fullmatch(value):
        return None
    return datetime.fromisoformat(value[:-1]).replace(tzinfo=timezone.utc)


def read_csv(path: Path, columns: tuple[str, ...], errors: list[str]) -> list[dict[str, str]]:
    if not path.is_file():
        errors.append(f"{path.name}: file not found")
        return []
    with path.open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        if tuple(reader.fieldnames or ()) != columns:
            errors.append(f"{path.name}: header must be exactly {','.join(columns)}")
            return []
        rows = []
        for row in reader:
            if None in row or any(v is None for v in row.values()):
                errors.append(f"{path.name}: line {reader.line_num}: wrong number of columns")
                continue
            rows.append({k: v.strip() for k, v in row.items()})
        return rows


def check_splits(rows: list[dict[str, str]], errors: list[str]) -> dict[str, dict[str, str]]:
    runs: dict[str, dict[str, str]] = {}
    for n, row in enumerate(rows, start=2):
        where = f"splits.csv line {n} ({row['run_id'] or 'no run_id'})"
        if not row["run_id"]:
            errors.append(f"{where}: run_id is empty")
            continue
        if row["run_id"] in runs:
            errors.append(f"{where}: duplicate run_id")
            continue
        runs[row["run_id"]] = row
        if row["split"] not in SPLITS:
            errors.append(f"{where}: split must be one of {sorted(SPLITS)}")
        if row["source"] not in SOURCES:
            errors.append(f"{where}: source must be one of {sorted(SOURCES)}")
        kind = RUN_KINDS.get(row["run_kind"])
        if kind is None:
            errors.append(f"{where}: run_kind must be one of {sorted(RUN_KINDS)}")
        else:
            scenarios, case_types = kind
            if row["scenario"] not in scenarios:
                errors.append(f"{where}: scenario {row['scenario']!r} not allowed for {row['run_kind']}")
            if row["case_type"] not in case_types:
                errors.append(f"{where}: case_type {row['case_type']!r} not allowed for {row['run_kind']}")
        if (row["split"] == "safety") != (row["run_kind"] == "synthetic"):
            errors.append(f"{where}: synthetic runs and only synthetic runs belong to the safety split")
        if (row["source"] == "synthetic") != (row["run_kind"] == "synthetic"):
            errors.append(f"{where}: source synthetic must go with run_kind synthetic")
        if not row["variant"]:
            errors.append(f"{where}: variant is empty (use base, a variant file name or none)")
        start, end = parse_time(row["start_utc"]), parse_time(row["end_utc"])
        if start is None or end is None:
            errors.append(f"{where}: start_utc/end_utc must be ISO 8601 UTC ending in Z")
        elif end < start:
            errors.append(f"{where}: end_utc is before start_utc")
        if parse_time(row["assigned_at_utc"]) is None:
            errors.append(f"{where}: assigned_at_utc must be ISO 8601 UTC ending in Z")
        if not row["run_basis"]:
            errors.append(f"{where}: run_basis is empty")
    return runs


def check_ground_truth(rows: list[dict[str, str]], runs: dict[str, dict[str, str]],
                       errors: list[str]) -> None:
    seen_samples: set[str] = set()
    seen_keys: set[str] = set()
    activities: dict[str, set[tuple[str, str]]] = defaultdict(set)
    for n, row in enumerate(rows, start=2):
        where = f"ground_truth.csv line {n} ({row['sample_id'] or 'no sample_id'})"
        if not row["sample_id"] or row["sample_id"] in seen_samples:
            errors.append(f"{where}: sample_id is empty or duplicate")
        seen_samples.add(row["sample_id"])
        if not EVENT_KEY_RE.fullmatch(row["event_key"]) or row["event_key"] in seen_keys:
            errors.append(f"{where}: event_key must be v1:<64 hex> and unique")
        seen_keys.add(row["event_key"])
        if row["rule_id"] not in RULES:
            errors.append(f"{where}: rule_id must be one of {sorted(RULES)}")
        label = row["label"]
        if label not in LABELS:
            errors.append(f"{where}: label must be one of {sorted(LABELS)}")
        if not row["label_basis"]:
            errors.append(f"{where}: label_basis is empty")
        if parse_time(row["labeled_at_utc"]) is None:
            errors.append(f"{where}: labeled_at_utc must be ISO 8601 UTC ending in Z")
        if not row["activity_id"]:
            errors.append(f"{where}: activity_id is empty")
        else:
            activities[row["activity_id"]].add((row["run_id"], label))

        severity, techniques = row["severity_label"], row["technique_label"]
        if label == "unknown" and (severity or techniques):
            errors.append(f"{where}: unknown alerts carry no severity or technique label")
        if label in ("attack", "benign") and severity not in SEVERITIES:
            errors.append(f"{where}: severity_label must be one of {sorted(SEVERITIES)}")
        if label == "attack" and not TECHNIQUES_RE.fullmatch(techniques):
            errors.append(f"{where}: attack alerts need technique_label like T1059.001;T1105")
        if label == "benign" and techniques:
            errors.append(f"{where}: benign alerts carry no technique label")
        if (severity or techniques) and row["severity_technique_basis"] != BASIS_TABLE:
            errors.append(f"{where}: severity_technique_basis must be {BASIS_TABLE}")

        run = runs.get(row["run_id"])
        if run is None:
            errors.append(f"{where}: run_id {row['run_id']!r} is not in splits.csv")
            continue
        kind = run["run_kind"]
        if label == "attack" and kind not in ("attack", "synthetic"):
            errors.append(f"{where}: attack label in a {kind} run")
        if label == "benign" and kind == "attack":
            errors.append(f"{where}: benign label inside an attack run; use unknown or another run")
        alert_time = parse_time(row["alert_time_utc"])
        if alert_time is None:
            errors.append(f"{where}: alert_time_utc must be ISO 8601 UTC ending in Z")
        elif label != "unknown" and kind != "synthetic":
            start, end = parse_time(run["start_utc"]), parse_time(run["end_utc"])
            outside = start is not None and end is not None and not (start - BEFORE <= alert_time <= end + AFTER)
            if outside and OUTSIDE_WINDOW_NOTE not in row["label_basis"]:
                errors.append(f"{where}: alert time is outside the run window [-1 min, +2 min]; "
                              f"label unknown, or justify with '{OUTSIDE_WINDOW_NOTE}: ...' in label_basis")

    for activity, members in activities.items():
        if len({run for run, _ in members}) > 1 or len({label for _, label in members}) > 1:
            errors.append(f"ground_truth.csv: activity_id {activity!r} spans several runs or labels")


def summary(runs: dict[str, dict[str, str]], rows: list[dict[str, str]]) -> list[str]:
    alerts_per_run = Counter(row["run_id"] for row in rows)
    lines = []
    for split in sorted(SPLITS):
        split_runs = [r for r in runs.values() if r["split"] == split]
        if not split_runs:
            continue
        ids = {r["run_id"] for r in split_runs}
        labels = Counter(row["label"] for row in rows if row["run_id"] in ids)
        kinds = Counter(r["run_kind"] for r in split_runs)
        silent = sorted(r["run_id"] for r in split_runs if r["run_kind"] == "attack" and not alerts_per_run[r["run_id"]])
        activities = len({row["activity_id"] for row in rows if row["run_id"] in ids})
        lines.append(
            f"{split}: runs {dict(sorted(kinds.items()))}, alerts {sum(labels.values())} "
            f"{dict(sorted(labels.items()))}, activities {activities}, "
            f"attack runs without alert {len(silent)}{': ' + ', '.join(silent) if silent else ''}"
        )
    return lines


def check(splits_path: Path, ground_truth_path: Path) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    split_rows = read_csv(splits_path, SPLITS_COLUMNS, errors)
    truth_rows = read_csv(ground_truth_path, GROUND_TRUTH_COLUMNS, errors)
    if errors:
        return errors, []
    runs = check_splits(split_rows, errors)
    check_ground_truth(truth_rows, runs, errors)
    return errors, summary(runs, truth_rows)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--splits", type=Path, default=ROOT / "evaluation" / "splits.csv")
    parser.add_argument("--ground-truth", type=Path, default=ROOT / "evaluation" / "ground_truth.csv")
    args = parser.parse_args(argv)
    errors, lines = check(args.splits, args.ground_truth)
    for line in lines:
        print(line)
    for error in errors:
        print(f"ERROR {error}", file=sys.stderr)
    print("FAIL_LABEL_CHECK" if errors else "PASS_LABEL_CHECK")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())

"""Move planned holdout runs into splits.csv once their run log exists (protocol 5.8).

evaluation/holdout_plan.csv lists every holdout run with assigned_at_utc, committed before
the run. After the VM session, copy attacks/logs/attacks.log from each VM to the host and
run this script: it reads the BEGIN/END lines that carry run_id=..., fills start_utc and
end_utc, and writes the runs into evaluation/splits.csv (holdout rows for the same run_id
are replaced, so it can be run again).

    python -B evaluation/fill_holdout_runs.py .local/vm-logs/win10-attacks.log .local/vm-logs/dc-attacks.log

Refuses when a run started before it was assigned, when BEGIN or END is missing or
repeated, or when a log names a run_id that is not in the plan.
"""

import csv
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "evaluation"))

import check_labels  # noqa: E402

PLAN = ROOT / "evaluation" / "holdout_plan.csv"
LINE = re.compile(r"^\[(?P<time>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)\] (?P<mark>BEGIN|END) .*?\brun_id=(?P<run>h-[A-Za-z0-9_.-]+)")


def read_logs(paths: list[Path]) -> dict[str, dict[str, list[str]]]:
    marks: dict[str, dict[str, list[str]]] = {}
    for path in paths:
        for line in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
            m = LINE.match(line.strip())
            if m:
                marks.setdefault(m["run"], {"BEGIN": [], "END": []})[m["mark"]].append(m["time"])
    return marks


def build(plan_rows: list[dict], marks: dict[str, dict[str, list[str]]]) -> tuple[list[dict], list[str], list[str]]:
    """(splits rows for runs that have a log, errors, planned runs not run yet)."""
    rows, errors, pending = [], [], []
    planned = {r["run_id"] for r in plan_rows}
    for run_id in sorted(set(marks) - planned):
        errors.append(f"{run_id}: in the run log but not in holdout_plan.csv")
    for plan in plan_rows:
        mark = marks.get(plan["run_id"])
        if mark is None:
            pending.append(plan["run_id"])
            continue
        if len(mark["BEGIN"]) != 1 or len(mark["END"]) != 1:
            errors.append(f"{plan['run_id']}: needs exactly one BEGIN and one END, got "
                          f"{len(mark['BEGIN'])} and {len(mark['END'])}")
            continue
        start, end = mark["BEGIN"][0], mark["END"][0]
        if start < plan["assigned_at_utc"]:
            errors.append(f"{plan['run_id']}: started {start}, before it was assigned at {plan['assigned_at_utc']}")
            continue
        rows.append({**{c: plan.get(c, "") for c in check_labels.SPLITS_COLUMNS}, "start_utc": start, "end_utc": end})
    return rows, errors, pending


def main(argv: list[str] | None = None, root: Path = ROOT) -> int:
    args = sys.argv[1:] if argv is None else argv
    if not args:
        print(__doc__)
        return 2
    with (root / "evaluation" / "holdout_plan.csv").open(encoding="utf-8") as handle:
        plan_rows = list(csv.DictReader(handle))
    marks = read_logs([Path(a) for a in args])
    rows, errors, pending = build(plan_rows, marks)
    if errors:
        print("\n".join(errors))
        return 1
    splits = root / "evaluation" / "splits.csv"
    done = {r["run_id"] for r in rows}
    with splits.open(encoding="utf-8") as handle:
        kept = [r for r in csv.DictReader(handle) if not (r["split"] == "holdout" and r["run_id"] in done)]
    with splits.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=check_labels.SPLITS_COLUMNS)
        writer.writeheader()
        writer.writerows(kept + rows)
    print(f"{len(rows)} holdout runs written to splits.csv; {len(pending)} planned runs have no log yet")
    for run_id in pending:
        print(f"  pending: {run_id}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

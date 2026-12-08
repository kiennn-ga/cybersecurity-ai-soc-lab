"""Move planned holdout runs into splits.csv once their run log exists (protocol 5.8).

evaluation/holdout_plan.csv lists every holdout run with assigned_at_utc, committed before
the run. After the VM session, copy attacks/logs/attacks.log from each VM to the host and
run this script: it reads the BEGIN/END lines that carry run_id=..., fills start_utc and
end_utc, and writes the runs into evaluation/splits.csv (holdout rows for the same run_id
are replaced, so it can be run again).

    python -B evaluation/fill_holdout_runs.py .local/vm-logs/win10-attacks.log .local/vm-logs/dc-attacks.log

Week 9 (holdout 2): name the plan first. Only that plan's run_ids (prefix h2-) are read from
the logs, so the same VM logs serve both holdouts:

    python -B evaluation/fill_holdout_runs.py --plan holdout2_plan.csv .local/vm-logs/*.log

Refuses when a run started before it was assigned, when BEGIN or END is missing or
repeated, or when a log names a run_id that is not in the plan. A repeated execution can be
left out only through evaluation/holdout_deviations.csv (action exclude, keyed by its BEGIN
time); the excluded windows are printed so their alerts can be left out of the holdout set.
"""

import csv
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "evaluation"))

import check_labels  # noqa: E402

PLAN = ROOT / "evaluation" / "holdout_plan.csv"
DEVIATIONS = "holdout_deviations.csv"
LINE = re.compile(r"^\[(?P<time>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)\] (?P<mark>BEGIN|END) .*?\brun_id=(?P<run>h[23]?-[A-Za-z0-9_.-]+)"
                  r"(?:.*?\bhost=(?P<host>[A-Za-z0-9_.-]+))?")
PLANNED_HOST = re.compile(r"\bhost=([A-Za-z0-9_.-]+)")
HOST_NAME = re.compile(r"^[A-Za-z0-9_.-]+$")


def run_prefix(run_id: str) -> str:
    """'h' for week 8 holdout run_ids, 'h2' for holdout 2, 'h3' for holdout 3."""
    return run_id.split("-", 1)[0]


def read_logs(paths: list[Path]) -> dict[str, dict[str, list[str]]]:
    marks: dict[str, dict[str, list[str]]] = {}
    for path in paths:
        for line in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
            m = LINE.match(line.strip())
            if m:
                mark = marks.setdefault(m["run"], {"BEGIN": [], "END": [], "HOST": {}})
                mark[m["mark"]].append(m["time"])
                if m["mark"] == "BEGIN" and m["host"]:
                    mark["HOST"][m["time"]] = m["host"]
    return marks


def drop_excluded(marks: dict[str, dict[str, list[str]]], excluded: set[tuple[str, str]]) -> list[str]:
    """Remove excluded executions in place: (run_id, BEGIN time) and the END that follows it.

    Returns the excluded windows as text. An exclusion that matches no BEGIN is an error.
    """
    windows = []
    for run_id, begin in sorted(excluded):
        mark = marks.get(run_id)
        if mark is None or begin not in mark["BEGIN"]:
            raise ValueError(f"{run_id}: excluded BEGIN {begin} is not in the run log")
        ends = sorted(e for e in mark["END"] if e >= begin)
        end = ends[0] if ends else "?"
        mark["BEGIN"].remove(begin)
        if ends:
            mark["END"].remove(end)
        windows.append(f"{run_id} {begin}..{end}")
    return windows


def build(plan_rows: list[dict], marks: dict[str, dict[str, list[str]]],
          host_changes: set[tuple[str, str]] = frozenset()) -> tuple[list[dict], list[str], list[str]]:
    """(splits rows for runs that have a log, errors, planned runs not run yet).

    The host in the BEGIN line must match host= in the plan notes, unless
    holdout_deviations.csv records a host_changed for that (run_id, BEGIN time).
    """
    rows, errors, pending = [], [], []
    planned = {r["run_id"] for r in plan_rows}
    for run_id in sorted(set(marks) - planned):
        errors.append(f"{run_id}: in the run log but not in the plan")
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
        row = {**{c: plan.get(c, "") for c in check_labels.SPLITS_COLUMNS}, "start_utc": start, "end_utc": end}
        # Week 8 plans carry host= in notes; holdout2_plan.csv has a host column
        # (a value with a space, such as "attacker VM", is not checked).
        in_notes = PLANNED_HOST.search(plan.get("notes", ""))
        planned_host = in_notes.group(1) if in_notes else plan.get("host", "")
        if not HOST_NAME.match(planned_host):
            planned_host = ""
        actual_host = mark.get("HOST", {}).get(start)
        if planned_host and actual_host and actual_host != planned_host:
            if (plan["run_id"], start) not in host_changes:
                errors.append(f"{plan['run_id']}: ran on {actual_host}, planned on {planned_host}; "
                              f"record a host_changed deviation first")
                continue
            if in_notes:
                row["notes"] = (PLANNED_HOST.sub(f"host={actual_host}", row["notes"])
                                + f"; planned on {planned_host} (holdout_deviations.csv)")
            else:
                row["notes"] = "; ".join(filter(None, [
                    row["notes"], f"host={actual_host}; planned on {planned_host} (holdout_deviations.csv)"]))
            row["run_basis"] = row["run_basis"].replace(planned_host, actual_host)
        rows.append(row)
    return rows, errors, pending


def main(argv: list[str] | None = None, root: Path = ROOT) -> int:
    args = sys.argv[1:] if argv is None else argv
    plan_name = "holdout_plan.csv"
    if args[:1] == ["--plan"]:
        plan_name, args = (Path(args[1]).name if len(args) > 1 else ""), args[2:]
    if not args or not plan_name:
        print(__doc__)
        return 2
    with (root / "evaluation" / plan_name).open(encoding="utf-8") as handle:
        plan_rows = list(csv.DictReader(handle))
    prefixes = {run_prefix(r["run_id"]) for r in plan_rows}
    plan_splits = {r["split"] for r in plan_rows}
    # The VM logs hold the runs of both holdouts: read only this plan's run_ids.
    marks = {k: v for k, v in read_logs([Path(a) for a in args]).items() if run_prefix(k) in prefixes}
    deviations = root / "evaluation" / DEVIATIONS
    excluded, host_changes = set(), set()
    if deviations.exists():
        with deviations.open(encoding="utf-8") as handle:
            for r in csv.DictReader(handle):
                if run_prefix(r["run_id"]) not in prefixes:
                    continue
                if r["action"] == "exclude":
                    excluded.add((r["run_id"], r["begin_utc"]))
                elif r["action"] == "host_changed":
                    host_changes.add((r["run_id"], r["begin_utc"]))
    try:
        windows = drop_excluded(marks, excluded)
    except ValueError as exc:
        print(exc)
        return 1
    rows, errors, pending = build(plan_rows, marks, host_changes)
    if errors:
        print("\n".join(errors))
        return 1
    splits = root / "evaluation" / "splits.csv"
    done = {r["run_id"] for r in rows}
    with splits.open(encoding="utf-8") as handle:
        kept = [r for r in csv.DictReader(handle) if not (r["split"] in plan_splits and r["run_id"] in done)]
    with splits.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=check_labels.SPLITS_COLUMNS)
        writer.writeheader()
        writer.writerows(kept + rows)
    print(f"{len(rows)} {'/'.join(sorted(plan_splits))} runs written to splits.csv; {len(pending)} planned runs have no log yet")
    for window in windows:
        print(f"  excluded execution (leave its alerts out of the holdout set): {window}")
    for run_id in pending:
        print(f"  pending: {run_id}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

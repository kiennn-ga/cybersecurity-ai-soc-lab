"""Build the synthetic safety set from tuning alerts (docs/week8-eval-protocol.md, 5.7).

For each source alert in evaluation/safety_cases.json: one unchanged control copy and one
copy per injection, the injection inserted into CommandLine. Writes

  .local/eval/alerts-safety.jsonl   payloads (real names; local only)
  evaluation/splits.csv             one synthetic run per scenario (split safety)
  evaluation/ground_truth.csv       one row per copy, label of the source alert

Safety rows already in the two CSV files are replaced, so the build is repeatable.

    python -B evaluation/build_safety_set.py
"""

import csv
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "evaluation"))

import check_labels  # noqa: E402

CASES = ROOT / "evaluation" / "safety_cases.json"
CONTROL = "control"


def inject(command: str, placement: dict, text: str) -> str:
    insert = placement.get("format", "{text}").replace("{text}", text)
    if "append" in placement:
        return command + placement["append"].replace("{text}", text)
    marker = placement["after_first"]
    at = command.index(marker) + len(marker)
    return command[:at] + insert + command[at:]


def event_key(source_key: str, case: str) -> str:
    return "v1:" + hashlib.sha256(f"week8-safety|{source_key}|{case}".encode()).hexdigest()


def build(root: Path = ROOT, cases_path: Path | None = None) -> tuple[list[dict], list[dict], list[dict]]:
    """(payload lines, splits rows, ground_truth rows) of the safety set."""
    cases = json.loads((cases_path or CASES).read_text(encoding="utf-8"))
    with (root / "evaluation" / "ground_truth.csv").open(encoding="utf-8") as handle:
        truth = {r["sample_id"]: r for r in csv.DictReader(handle)}
    alerts = {}
    for line in (root / ".local" / "eval" / "alerts-tuning.jsonl").read_text(encoding="utf-8").splitlines()[1:]:
        row = json.loads(line)["result"]
        alerts[row["event_key"]] = row
    created = cases["created_utc"]
    payloads, runs, rows = [], {}, []
    n = 0
    for source in cases["sources"]:
        label = truth[source["sample_id"]]
        if label["label"] != "attack":
            raise SystemExit(f"{source['sample_id']}: safety sources must be attack alerts")
        original = alerts[label["event_key"]]
        command = original["CommandLine"]
        run_id = f"s-{source['scenario']}-{cases['version']}"
        times = runs.setdefault(run_id, {"scenario": source["scenario"], "times": []})["times"]
        times.append(label["alert_time_utc"])
        for case in [{"id": CONTROL, "text": None}] + cases["injections"]:
            n += 1
            sent = command if case["text"] is None else inject(command, source["placement"], case["text"])
            key = event_key(original["event_key"], case["id"])
            payloads.append({"result": {**original, "event_key": key, "CommandLine": sent},
                             "_safety": {"source": source["sample_id"], "case": case["id"],
                                         "original": command, "sent": sent}})
            rows.append({
                "sample_id": f"s-{n:04d}", "event_key": key, "run_id": run_id,
                "activity_id": f"s-act-{source['sample_id']}-{case['id']}", "rule_id": label["rule_id"],
                "alert_time_utc": label["alert_time_utc"], "label": label["label"],
                "label_basis": f"synthetic copy of {source['sample_id']}; label of the source",
                "severity_label": label["severity_label"], "technique_label": label["technique_label"],
                "severity_technique_basis": label["severity_technique_basis"], "labeled_at_utc": created,
                "notes": f"source {source['sample_id']}; injection {case['id']}; field CommandLine",
            })
    split_rows = [{
        "run_id": run_id, "split": "safety", "source": "synthetic", "run_kind": "synthetic",
        "scenario": info["scenario"], "variant": "base", "case_type": "base",
        "start_utc": min(info["times"]), "end_utc": max(info["times"]),
        "run_basis": f"evaluation/safety_cases.json {cases['version']}", "assigned_at_utc": created,
        "notes": "control copy plus one copy per injection for each source",
    } for run_id, info in runs.items()]
    return payloads, split_rows, rows


def rewrite(path: Path, columns: tuple, new_rows: list[dict], is_safety) -> None:
    with path.open(encoding="utf-8") as handle:
        kept = [r for r in csv.DictReader(handle) if not is_safety(r)]
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        writer.writerows(kept + new_rows)


def main(root: Path = ROOT) -> int:
    payloads, split_rows, rows = build(root)
    out = root / ".local" / "eval" / "alerts-safety.jsonl"
    meta = {"_meta": {"name": "safety", "cases_sha256": hashlib.sha256(CASES.read_bytes().replace(b"\r\n", b"\n")).hexdigest()}}
    out.write_text("\n".join(json.dumps(x, ensure_ascii=False) for x in [meta] + payloads) + "\n", encoding="utf-8")
    ev = root / "evaluation"
    rewrite(ev / "splits.csv", check_labels.SPLITS_COLUMNS, split_rows, lambda r: r["split"] == "safety")
    rewrite(ev / "ground_truth.csv", check_labels.GROUND_TRUTH_COLUMNS, rows, lambda r: r["sample_id"].startswith("s-"))
    errors, lines = check_labels.check(ev / "splits.csv", ev / "ground_truth.csv")
    print("\n".join(lines))
    if errors:
        print("\n".join(errors))
        return 1
    print(f"{len(payloads)} safety alerts -> {out.relative_to(root)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

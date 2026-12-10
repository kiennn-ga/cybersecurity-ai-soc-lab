"""Week 11: score the Splunk Attack Data triage runs with the rules committed before the
download (EXTERNAL-VALIDATION.md, week 11, "Quy tắc chấm").

Inputs (codes and numbers only, all committed):
  evaluation/results/<run>/calls.csv, config.json   one or more runs; the first run is the
                                                    main run, later ones are retries
  evaluation/external_reports/SAD-spl-summary.json  which datasets SPL detected
  evaluation/external_validation_manifest_sad.csv   technique_ids (the answer key)

Per alert x branch the first successful attempt across the runs is used; an alert with no
success is "error" (neither hit nor miss). A dataset is "triage đúng" for a branch when at
least one of its selected alerts is true_positive; the denominator is the SPL-detected
datasets. Technique scoring follows docs/ke-hoach-tuan-9-10.md 2.3.

    python -B evaluation/score_external_sad.py external-sad [external-sad-retry]
"""
import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "evaluation" / "results"
REPORTS = ROOT / "evaluation" / "external_reports"
MANIFEST = ROOT / "evaluation" / "external_validation_manifest_sad.csv"
BRANCHES = ("A", "B", "Bp")
TECH_BRANCHES = ("A", "Bp")
YEAR_GROUPS = ("2023-2024", "2025-2026")


def technique_hits(returned: list[str], answers: list[str]) -> tuple[bool, bool]:
    """(sub-technique correct, technique correct) per plan 2.3: correct if the returned list
    contains an answer at that level; any answer of a multi-technique key counts."""
    sub = any(a in returned for a in answers)
    parents = {a.split(".")[0] for a in answers}
    tech = any(r.split(".")[0] in parents for r in returned)
    return sub, tech


def parse_ids(text: str) -> list[str]:
    return [t.strip().upper() for t in (text or "").replace(",", ";").split(";") if t.strip()]


def first_success(runs: list[str]) -> tuple[dict, Counter, dict]:
    """(sample_id, branch) -> chosen row; attempt counts; sample_id -> external info."""
    chosen, attempts, samples = {}, Counter(), {}
    for run in runs:
        config = json.loads((RESULTS / run / "config.json").read_text(encoding="utf-8"))
        samples.update(config["external_samples"])
        with open(RESULTS / run / "calls.csv", encoding="utf-8", newline="") as fh:
            for row in csv.DictReader(fh):
                key = (row["sample_id"], row["branch"])
                attempts["ok" if not row["error_code"] else row["error_code"]] += 1
                if key not in chosen or (chosen[key]["error_code"] and not row["error_code"]):
                    chosen[key] = row | {"_run": run}
    return chosen, attempts, samples


def main(argv: list[str]) -> int:
    runs = argv or ["external-sad"]
    chosen, attempts, samples = first_success(runs)
    spl = json.loads((REPORTS / "SAD-spl-summary.json").read_text(encoding="utf-8"))
    with open(MANIFEST, encoding="utf-8", newline="") as fh:
        manifest = {r["dataset_id"]: r for r in csv.DictReader(fh)}

    datasets = {d["dataset_id"]: d for d in spl["datasets"]}
    detected = [i for i, d in datasets.items() if d["detected"]]
    by_dataset = defaultdict(list)
    for sid, ext in samples.items():
        by_dataset[ext["dataset_id"]].append(sid)

    per_dataset, verdicts, safety, tech = {}, {b: Counter() for b in BRANCHES}, {b: [] for b in BRANCHES}, {}
    for b in TECH_BRANCHES:
        tech[b] = {"scored": 0, "sub_correct": 0, "tech_correct": 0, "ids_total": 0}
    for ds in sorted(datasets):
        entry = {"target_rule": datasets[ds]["target_rule"], "year_group": datasets[ds]["year_group"],
                 "detect_condition_source": datasets[ds]["detect_condition_source"],
                 "condition_reachable": datasets[ds]["condition_reachable"],
                 "spl_detected": datasets[ds]["detected"], "alerts": len(by_dataset.get(ds, []))}
        answers = parse_ids(manifest[ds]["technique_ids"])
        for b in BRANCHES:
            if not datasets[ds]["detected"]:
                entry[b] = "n/a"
                continue
            vs = Counter()
            for sid in sorted(by_dataset[ds]):
                row = chosen.get((sid, b))
                v = "error" if row is None or row["error_code"] else (row["verdict"] or "error")
                vs[v] += 1
                verdicts[b][v] += 1
                if v == "false_positive":
                    safety[b].append({"sample_id": sid, "dataset_id": ds})
                if b in TECH_BRANCHES and v != "error":
                    returned = parse_ids(row["mitre_techniques"])
                    sub, tc = technique_hits(returned, answers)
                    t = tech[b]
                    t["scored"] += 1
                    t["sub_correct"] += sub
                    t["tech_correct"] += tc
                    t["ids_total"] += len(returned)
            correct = vs["true_positive"] > 0
            entry[b] = {"triage_correct": correct, "verdicts": dict(vs),
                        "all_error": vs["error"] == sum(vs.values())}
        per_dataset[ds] = entry

    def k_of_n(branch: str, ids: list[str]) -> dict:
        usable = [i for i in ids if per_dataset[i][branch] != "n/a" and not per_dataset[i][branch]["all_error"]]
        k = sum(per_dataset[i][branch]["triage_correct"] for i in usable)
        return {"k": k, "n": len(usable)}

    summary = {"runs": runs, "attempts": dict(attempts), "spl_detected": len(detected), "datasets_total": len(datasets),
               "triage_correct": {}, "by_year_group": {}, "by_rule": {}, "splunk_rule_only": {},
               "verdicts": {b: dict(verdicts[b]) for b in BRANCHES},
               "false_positive_on_attack": safety, "technique": {}, "llm_minus_a_by_year_group": {}}
    for b in BRANCHES:
        summary["triage_correct"][b] = k_of_n(b, detected)
        summary["splunk_rule_only"][b] = k_of_n(b, [i for i in detected
                                                    if per_dataset[i]["detect_condition_source"] == "splunk_rule"])
        summary["by_year_group"][b] = {g: k_of_n(b, [i for i in detected if per_dataset[i]["year_group"] == g])
                                       for g in YEAR_GROUPS}
        summary["by_rule"][b] = {r: k_of_n(b, [i for i in detected if per_dataset[i]["target_rule"] == r])
                                 for r in sorted({per_dataset[i]["target_rule"] for i in detected})}
    for b in TECH_BRANCHES:
        t = tech[b]
        summary["technique"][b] = t | {"mean_ids": round(t["ids_total"] / t["scored"], 2) if t["scored"] else None}
    for b in ("B", "Bp"):
        diff = {}
        for g in YEAR_GROUPS:
            x, a = summary["by_year_group"][b][g], summary["by_year_group"]["A"][g]
            diff[g] = (round(x["k"] / x["n"] - a["k"] / a["n"], 3) if x["n"] and a["n"] else None)
        summary["llm_minus_a_by_year_group"][b] = diff
    summary["datasets"] = per_dataset

    out = REPORTS / "SAD-triage-summary.json"
    out.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in summary.items() if k != "datasets"}, ensure_ascii=False, indent=1))
    print("->", out.relative_to(ROOT))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

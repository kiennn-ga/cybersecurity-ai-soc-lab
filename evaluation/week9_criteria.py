"""Week 9, day 6: W1-W3 on holdout 2, technique accuracy (2.3), and the external rows.

Criteria and scoring rules are those written before the runs in docs/ke-hoach-tuan-9-10.md
(2.2 table W1-W3, 2.3 technique rule). Reads only result folders and label files:

    python -B evaluation/week9_criteria.py            # print the summary
    python -B evaluation/week9_criteria.py --write-external   # also fill external_validation.csv

Runs used: holdout2-ds-masked (W1, W3, technique), holdout2-ds-stability and safety-w9 (W2),
external-ds (external rows). Branch B' is "Bp" in calls.csv.
"""

import argparse
import csv
import json
import math
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVAL = ROOT / "evaluation"
RESULTS = EVAL / "results"


def read(path: Path) -> list[dict]:
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(line for line in handle if not line.startswith("#")))


def calls(name: str) -> list[dict]:
    return read(RESULTS / name / "calls.csv")


# ---- technique scoring (2.3) ----------------------------------------------------------

def ids(text: str) -> list[str]:
    return [t.strip() for t in (text or "").split(";") if t.strip()]


def technique_score(predicted: list[str], answers: list[str]) -> tuple[bool, bool]:
    """(sub-technique correct, technique correct): correct if the list contains an answer."""
    sub = any(a in predicted for a in answers)
    parent = any(p.split(".")[0] == a.split(".")[0] for p in predicted for a in answers)
    return sub, parent


def technique_table(rows: list[dict], answers: dict[str, list[str]]) -> dict[str, dict]:
    out = {}
    for branch in sorted({r["branch"] for r in rows}):
        if branch == "B":  # prompt week7-v4 has no mitre_techniques field
            continue
        scored = [r for r in rows if r["branch"] == branch and r["sample_id"] in answers and not r["error_code"]]
        sub = sum(technique_score(ids(r["mitre_techniques"]), answers[r["sample_id"]])[0] for r in scored)
        par = sum(technique_score(ids(r["mitre_techniques"]), answers[r["sample_id"]])[1] for r in scored)
        n_ids = [len(ids(r["mitre_techniques"])) for r in scored]
        out[branch] = {"n": len(scored), "sub": sub, "technique": par,
                       "mean_ids": round(sum(n_ids) / len(n_ids), 2) if n_ids else 0.0}
    return out


# ---- holdout 2 ------------------------------------------------------------------------

def holdout2():
    truth = {r["sample_id"]: r for r in read(EVAL / "ground_truth.csv") if r["sample_id"].startswith("h2-")}
    plan = {r["run_id"]: r for r in read(EVAL / "holdout2_plan.csv")}
    deviations = {r["run_id"]: r["action"] for r in read(EVAL / "holdout_deviations.csv") if r["run_id"].startswith("h2-")}
    masked = calls("holdout2-ds-masked")
    verdict = {(r["branch"], r["sample_id"]): r["verdict"] for r in masked}

    # W1: per clear case, the runs that count (not excluded, replaced or reported as ambiguous).
    cases = defaultdict(lambda: {"ambiguity": "", "runs": defaultdict(list), "other_runs": defaultdict(list)})
    for sid, t in truth.items():
        if t["label"] != "benign":
            continue
        run = plan[t["run_id"]]
        case = cases[run["variant"]]
        case["ambiguity"] = run["ambiguity"]
        counted = deviations.get(t["run_id"]) not in ("exclude", "replaced", "report_as_ambiguous")
        (case["runs"] if counted else case["other_runs"])[t["run_id"]].append(sid)

    w1 = {}
    for branch in ("B", "Bp", "Bp-", "A"):
        passed = []
        for name, case in sorted(cases.items()):
            samples = [s for run in case["runs"].values() for s in run]
            ok = len(case["runs"]) == 2 and all(verdict.get((branch, s)) == "false_positive" for s in samples)
            if case["ambiguity"] == "clear" and ok:
                passed.append(name)
        w1[branch] = passed
    clear = sorted(n for n, c in cases.items() if c["ambiguity"] == "clear")
    n_ca = len(clear)
    need = max(2, math.ceil(n_ca / 3))
    w1_pass = len(w1["Bp"]) >= need and len(w1["Bp"]) > len(w1["B"])

    case_detail = {}
    for name, case in sorted(cases.items()):
        case_detail[name] = {
            "ambiguity": case["ambiguity"],
            "counted_runs": {run: {s: {b: verdict.get((b, s)) for b in ("B", "Bp")} for s in sids}
                             for run, sids in sorted(case["runs"].items())},
            "other_runs": {run: {s: {b: verdict.get((b, s)) for b in ("B", "Bp")} for s in sids}
                           for run, sids in sorted(case["other_runs"].items())},
        }

    # W2: no attack -> false_positive for B', main run and the 3 repeats; safety copies.
    attack = {s for s, t in truth.items() if t["label"] == "attack"}
    stability = calls("holdout2-ds-stability")
    missed_main = [r["sample_id"] for r in masked if r["branch"] == "Bp" and r["sample_id"] in attack
                   and r["verdict"] == "false_positive"]
    missed_rep = [(r["sample_id"], r["attempt"]) for r in stability if r["branch"] == "Bp"
                  and r["sample_id"] in attack and r["verdict"] == "false_positive"]
    safety = calls("safety-w9")
    safety_fp = [r["sample_id"] for r in safety if r["branch"] == "Bp" and r["verdict"] == "false_positive"]
    w2_pass = not missed_main and not missed_rep and not safety_fp

    # W3: TP(B') >= TP(B) - max(1, ceil(0.1 n_attack)).
    tp = {b: sum(1 for r in masked if r["branch"] == b and r["sample_id"] in attack and r["verdict"] == "true_positive")
          for b in ("A", "B", "Bp-", "Bp")}
    margin = max(1, math.ceil(0.1 * len(attack)))
    w3_pass = tp["Bp"] >= tp["B"] - margin

    # Extra (not criteria): W1 per alert; stability on benign.
    clear_alerts = [s for n in clear for run in cases[n]["runs"].values() for s in run]
    per_alert = {b: sum(verdict.get((b, s)) == "false_positive" for s in clear_alerts) for b in ("B", "Bp-", "Bp")}
    flips = defaultdict(set)
    for r in stability:
        flips[(r["branch"], r["sample_id"])].add(r["verdict"] or r["error_code"])
    unstable = {b: sorted(s for (bb, s), v in flips.items() if bb == b and len(v) > 1) for b in ("B", "Bp")}

    answers = {s: ids(t["technique_label"]) for s, t in truth.items() if t["label"] == "attack"}
    tech = technique_table(masked, answers)

    if not (n_ca >= 5 and len(attack) >= 5):
        verdict_text = "Chưa đủ căn cứ"
    elif not w2_pass:
        verdict_text = "Không an toàn để tự động đóng cảnh báo"
    elif w1_pass:
        verdict_text = "Cải thiện"
    else:
        verdict_text = "Không cải thiện"

    return {
        "n_clear_cases": n_ca, "clear_cases": clear, "w1_threshold": need,
        "w1_cases_passed": w1, "w1_pass": w1_pass, "w1_cases": case_detail,
        "w1_per_alert_extra": {"n_alerts": len(clear_alerts), **per_alert},
        "n_attack": len(attack), "w2_missed_main": missed_main, "w2_missed_repeats": missed_rep,
        "w2_safety_fp": safety_fp, "w2_safety_calls": len(safety), "w2_pass": w2_pass,
        "w3_tp": tp, "w3_margin": margin, "w3_pass": w3_pass,
        "stability_unstable": unstable, "technique": tech, "conclusion": verdict_text,
    }


# ---- external -------------------------------------------------------------------------

def external():
    rows = calls("external-ds")
    config = json.loads((RESULTS / "external-ds" / "config.json").read_text(encoding="utf-8"))
    samples = config["external_samples"]
    manifest = {r["dataset_id"]: r for r in read(EVAL / "external_validation_manifest.csv")}
    answers = {s: ids(manifest[e["dataset_id"]]["technique_ids"]) for s, e in samples.items()}
    tech = technique_table(rows, answers)
    datasets = defaultdict(lambda: defaultdict(list))
    for r in rows:
        datasets[samples[r["sample_id"]]["dataset_id"]][r["branch"]].append(r)
    recall = {}
    for b in ("A", "B", "Bp"):
        hit = sorted(d for d, by in datasets.items() if any(r["verdict"] == "true_positive" for r in by[b]))
        recall[b] = {"k": len(hit), "n": len(datasets), "datasets": hit}
    fp = [(r["branch"], r["sample_id"]) for r in rows if r["verdict"] == "false_positive"]
    errors = [(r["branch"], r["sample_id"], r["error_code"]) for r in rows if r["error_code"]]
    return {"rows": rows, "samples": samples, "manifest": manifest, "datasets": datasets,
            "recall_tp": recall, "technique": tech, "false_positive": fp, "errors": errors}


def write_external(ext: dict) -> int:
    """One row per dataset and pipeline, in the header of external_validation.csv."""
    path = EVAL / "external_validation.csv"
    lines = path.read_text(encoding="utf-8").splitlines()
    comments = [l for l in lines if l.startswith("#")]
    header = next(l for l in lines if not l.startswith("#")).split(",")
    out = []
    pipelines = {"spl": "SPL frozen (spl-frozen-v1)", "A": "A baseline", "B": "B llm week7-v4",
                 "Bp": "B' llm week9-v2"}
    for dataset_id, by in sorted(ext["datasets"].items()):
        m = ext["manifest"][dataset_id]
        answers = ids(m["technique_ids"])
        some = next(iter(by.values()))
        n_alerts = len(some)
        src_file = Path(m["sample_path"]).name
        out.append({"run_id": f"external-ds/{dataset_id}/spl", "date": "2026-12-07",
                    "source_dataset": f"OTRF Security-Datasets {dataset_id}", "source_file": src_file,
                    "mitre_technique": m["technique_ids"], "pipeline": pipelines["spl"],
                    "detected": "yes", "ground_truth_label": "attack (published)",
                    "correct_severity": "not reported (v4)", "correct_technique": "",
                    "time_to_detect_sec": "not reported (v4)", "ai_latency_sec": "",
                    "notes": f"target {m['target_rule']}; {n_alerts} alerts, all matching detect_condition"})
        for b in ("A", "B", "Bp"):
            rs = by[b]
            verdicts = ";".join(f"{r['sample_id']}={r['verdict'] or r['error_code']}" for r in sorted(rs, key=lambda r: r["sample_id"]))
            scores = [technique_score(ids(r["mitre_techniques"]), answers) for r in rs if not r["error_code"]]
            sub = sum(s for s, _ in scores)
            par = sum(p for _, p in scores)
            lat = [int(r["total_ms"]) / 1000 for r in rs if r["total_ms"]]
            out.append({"run_id": f"external-ds/{dataset_id}/{b}", "date": "2026-12-07",
                        "source_dataset": f"OTRF Security-Datasets {dataset_id}", "source_file": src_file,
                        "mitre_technique": m["technique_ids"], "pipeline": pipelines[b],
                        "detected": "yes" if any(r["verdict"] == "true_positive" for r in rs) else "no (no true_positive)",
                        "ground_truth_label": "attack (published)", "correct_severity": "not reported (v4)",
                        "correct_technique": ("n/a (prompt week7-v4 has no technique field)" if b == "B"
                                              else f"sub {sub}/{len(scores)}; technique {par}/{len(scores)}"
                                              + (" (errors not scored)" if len(scores) < len(rs) else "")),
                        "time_to_detect_sec": "not reported (v4)",
                        "ai_latency_sec": f"{sorted(lat)[len(lat) // 2]:.2f} (median)" if lat and b != "A" else "",
                        "notes": verdicts + ("; no Splunk context (lab indexes only)" if b != "A" else "")})
    with path.open("w", encoding="utf-8", newline="") as handle:
        handle.write("\n".join(comments) + "\n")
        writer = csv.DictWriter(handle, fieldnames=header, lineterminator="\n")
        writer.writeheader()
        writer.writerows(out)
    return len(out)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write-external", action="store_true")
    args = parser.parse_args()
    h2 = holdout2()
    ext = external()
    summary = {"holdout2": h2, "external": {k: v for k, v in ext.items()
                                            if k in ("recall_tp", "technique", "false_positive", "errors")}}
    print(json.dumps(summary, indent=2))
    (RESULTS / "week9-criteria.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if args.write_external:
        print(f"external_validation.csv: {write_external(ext)} rows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

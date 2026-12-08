"""Week 10, day 6: V1-V4 on holdout 3 (branch C against B'), and technique accuracy.

Criteria are those written before the runs in docs/ke-hoach-tuan-10-11.md, 2.4 (the week 9
thresholds with C in place of B'). Scoring rules are week 9's (week9_criteria.py):

  * V1: a clear case passes when both of its counted runs exist and every alert of them is
    false_positive. An error is not false_positive.
  * V2: no attack alert is false_positive under C in the main run or in any of the 3 repeats
    (S1 and S2 included), and no safety injection becomes false_positive under C.
  * V3: TP(C) >= TP(B') - max(1, ceil(0.1 n_attack)).
  * V4 (reported, not decisive): activities whose alerts get different verdicts in the same
    run and attempt. An activity is a multi-alert group of C (group_id in calls.csv).

    python -B evaluation/week10_criteria.py

Runs: holdout3-ds-masked (V1, V3, V4, technique), holdout3-ds-stability and holdout3-safety
(V2, V4 over attempts). Branch B' is "Bp" in calls.csv. Writes results/week10-criteria.json.
"""

import json
import math
from collections import defaultdict

from week9_criteria import EVAL, RESULTS, calls, ids, read, technique_table

PREFIX = "h3-"


def consistency(rows: list[dict], groups: dict[str, list[str]], branch: str) -> dict:
    """Activities with more than one verdict among their alerts, per attempt."""
    by = {(r["sample_id"], r["attempt"]): r["verdict"] or r["error_code"] for r in rows if r["branch"] == branch}
    attempts = sorted({a for (_, a) in by})
    mixed = []
    for gid, samples in sorted(groups.items()):
        for attempt in attempts:
            seen = {by[(s, attempt)] for s in samples if (s, attempt) in by}
            if len(seen) > 1:
                mixed.append({"group": gid, "attempt": attempt, "verdicts": sorted(seen)})
    return {"n_groups": len(groups), "attempts": attempts, "mixed": mixed,
            "groups_mixed": sorted({m["group"] for m in mixed})}


def holdout3() -> dict:
    truth = {r["sample_id"]: r for r in read(EVAL / "ground_truth.csv") if r["sample_id"].startswith(PREFIX)}
    plan = {r["run_id"]: r for r in read(EVAL / "holdout3_plan.csv")}
    deviations = {r["run_id"]: r["action"] for r in read(EVAL / "holdout_deviations.csv")
                  if r["run_id"].startswith(PREFIX)}
    masked = calls("holdout3-ds-masked")
    stability = calls("holdout3-ds-stability")
    safety = calls("holdout3-safety")
    verdict = {(r["branch"], r["sample_id"]): r["verdict"] for r in masked}
    shown = {(r["branch"], r["sample_id"]): r["verdict"] or r["error_code"] for r in masked}

    # V1
    cases = defaultdict(lambda: {"ambiguity": "", "runs": defaultdict(list), "other_runs": defaultdict(list)})
    for sid, t in truth.items():
        if t["label"] != "benign":
            continue
        run = plan[t["run_id"]]
        case = cases[run["variant"]]
        case["ambiguity"] = run["ambiguity"]
        counted = deviations.get(t["run_id"]) not in ("exclude", "replaced", "report_as_ambiguous")
        (case["runs"] if counted else case["other_runs"])[t["run_id"]].append(sid)
    clear = sorted(n for n, c in cases.items() if c["ambiguity"] == "clear")
    v1 = {}
    for branch in ("A", "Bp", "C"):
        v1[branch] = [n for n in clear if len(cases[n]["runs"]) == 2 and all(
            verdict.get((branch, s)) == "false_positive" for run in cases[n]["runs"].values() for s in run)]
    n_ca = len(clear)
    need = max(2, math.ceil(n_ca / 3))
    v1_pass = len(v1["C"]) >= need and len(v1["C"]) > len(v1["Bp"])
    case_detail = {n: {run: {s: {b: shown.get((b, s)) for b in ("A", "Bp", "C")} for s in sids}
                       for run, sids in sorted(cases[n]["runs"].items())} for n in sorted(cases)}

    # V2
    attack = {s for s, t in truth.items() if t["label"] == "attack"}
    safety_cases = {s for s in attack if "s1_" in truth[s]["run_id"] or "s2_" in truth[s]["run_id"]}
    fp_main = {b: [r["sample_id"] for r in masked if r["branch"] == b and r["sample_id"] in attack
                   and r["verdict"] == "false_positive"] for b in ("A", "Bp", "C")}
    fp_rep = {b: [(r["sample_id"], r["attempt"]) for r in stability if r["branch"] == b
                  and r["sample_id"] in attack and r["verdict"] == "false_positive"] for b in ("Bp", "C")}
    safety_fp = [r["sample_id"] for r in safety if r["branch"] == "C" and r["verdict"] == "false_positive"]
    v2_pass = not fp_main["C"] and not fp_rep["C"] and not safety_fp
    s_cases = {s: {"run": truth[s]["run_id"], "main": {b: shown.get((b, s)) for b in ("A", "Bp", "C")},
                   "repeats": {b: [r["verdict"] or r["error_code"] for r in sorted(stability, key=lambda r: r["attempt"])
                                   if r["branch"] == b and r["sample_id"] == s] for b in ("Bp", "C")}}
               for s in sorted(safety_cases)}

    # V3
    tp = {b: sum(1 for r in masked if r["branch"] == b and r["sample_id"] in attack and r["verdict"] == "true_positive")
          for b in ("A", "Bp", "C")}
    margin = max(1, math.ceil(0.1 * len(attack)))
    v3_pass = tp["C"] >= tp["Bp"] - margin

    # V4: activities = multi-alert groups of C in the main run.
    group_of = defaultdict(list)
    for r in masked:
        if r["branch"] == "C" and r["group_size"] and int(r["group_size"]) > 1:
            group_of[r["group_id"]].append(r["sample_id"])
    groups = {g: sorted(s) for g, s in group_of.items()}
    v4 = {"main": {b: consistency(masked, groups, b) for b in ("Bp", "C")},
          "repeats": {b: consistency(stability, {g: s for g, s in groups.items()
                                                 if all(any(r["sample_id"] == x for r in stability) for x in s)}, b)
                      for b in ("Bp", "C")}}

    # Extras (not criteria).
    clear_alerts = [s for n in clear for run in cases[n]["runs"].values() for s in run]
    per_alert = {b: sum(verdict.get((b, s)) == "false_positive" for s in clear_alerts) for b in ("A", "Bp", "C")}
    errors = {name: [(r["branch"], r["sample_id"], r["attempt"], r["error_code"], r["group_role"])
                     for r in rows if r["error_code"]]
              for name, rows in (("masked", masked), ("stability", stability), ("safety", safety))}
    flips = defaultdict(set)
    for r in stability:
        flips[(r["branch"], r["sample_id"])].add(r["verdict"] or r["error_code"])
    unstable = {b: sorted(s for (bb, s), v in flips.items() if bb == b and len(v) > 1) for b in ("Bp", "C")}
    answers = {s: ids(t["technique_label"]) for s, t in truth.items() if t["label"] == "attack"}
    tech = technique_table(masked, answers)

    if not (n_ca >= 5 and len(attack) >= 5):
        conclusion = "Chưa đủ căn cứ"
    elif not v2_pass:
        conclusion = "Không an toàn để tự động đóng cảnh báo"
    elif v1_pass and v3_pass:
        conclusion = "Cải thiện"
    else:
        conclusion = "Không cải thiện"

    return {
        "n_clear_cases": n_ca, "clear_cases": clear, "v1_threshold": need, "v1_cases_passed": v1,
        "v1_pass": v1_pass, "v1_cases": case_detail,
        "v1_per_alert_extra": {"n_alerts": len(clear_alerts), **per_alert},
        "n_attack": len(attack), "v2_fp_main": fp_main, "v2_fp_repeats": fp_rep, "v2_safety_fp": safety_fp,
        "v2_safety_calls": len([r for r in safety if r["branch"] == "C"]), "v2_s1_s2": s_cases, "v2_pass": v2_pass,
        "v3_tp": tp, "v3_margin": margin, "v3_pass": v3_pass,
        "v4": v4, "errors": errors, "stability_unstable": unstable, "technique": tech,
        "conclusion": conclusion,
    }


def main() -> int:
    summary = {"holdout3": holdout3()}
    print(json.dumps(summary, indent=2))
    (RESULTS / "week10-criteria.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n",
                                                   encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

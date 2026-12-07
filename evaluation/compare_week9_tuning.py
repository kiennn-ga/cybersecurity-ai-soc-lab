"""Week 9 day 3: compare B'/B'- (prompt week9-v1) with week 8's B/B- on the week 9 tuning set.

The week 8 answers come from tuning-ds-4-masked and holdout-ds-masked, which together cover
the 257 alerts of split tuning9 with the same masking. Branch A comes from a tuning9 mock run
(A never calls the model). Technique scoring follows docs/ke-hoach-tuan-9-10.md, 2.3.

    python -B evaluation/compare_week9_tuning.py tuning9-ds-1 --a-run tuning9-mock-1

Prints counts only and writes the same text to evaluation/results/<run>/week9-compare.md.
"""

import argparse
from collections import Counter, defaultdict
import csv
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WEEK8_RUNS = ("tuning-ds-4-masked", "holdout-ds-masked")
VERDICTS = ("true_positive", "false_positive", "needs_context", "error")


def calls(name: str) -> list[dict]:
    with (ROOT / "evaluation" / "results" / name / "calls.csv").open(encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def outcome(row: dict) -> str:
    return row["verdict"] if row["http_status"] == "200" and row["verdict"] else "error"


def technique_hit(predicted: list[str], answer: str) -> tuple[bool, bool]:
    """(sub-technique correct, technique correct) under plan 2.3; answer may hold two IDs."""
    answers = [a for a in answer.split(";") if a]
    exact = any(a in predicted for a in answers)
    parent = any(p.split(".")[0] == a.split(".")[0] for a in answers for p in predicted)
    return exact, parent


def report(run: str, a_run: str | None) -> list[str]:
    with (ROOT / "evaluation" / "ground_truth.csv").open(encoding="utf-8") as handle:
        truth = {r["sample_id"]: r for r in csv.DictReader(handle)}
    with (ROOT / "evaluation" / "splits.csv").open(encoding="utf-8") as handle:
        runs = {r["run_id"]: r for r in csv.DictReader(handle)}
    rows = [r for name in WEEK8_RUNS for r in calls(name) if r["branch"] in ("B", "B-")]
    rows += [r for r in calls(run) if r["branch"] in ("Bp", "Bp-")]
    if a_run:
        rows += [r for r in calls(a_run) if r["branch"] == "A"]
    by_branch = defaultdict(dict)
    for r in rows:
        by_branch[r["branch"]][r["sample_id"]] = r
    common = set.intersection(*(set(v) for v in by_branch.values()))
    out = [f"# {run}: B'/B'- (week9-v1) vs B/B- (week7-v4), {len(common)} alerts in every branch", ""]
    order = [b for b in ("A", "B-", "B", "Bp-", "Bp") if b in by_branch]

    out += ["| branch | label | " + " | ".join(VERDICTS) + " |", "|---|---|" + "---|" * len(VERDICTS)]
    for b in order:
        for label in ("attack", "benign", "unknown"):
            c = Counter(outcome(by_branch[b][s]) for s in common if truth[s]["label"] == label)
            out.append(f"| {b} | {label} | " + " | ".join(str(c[v]) for v in VERDICTS) + " |")

    out += ["", "## Benign by case (all alerts of the case false_positive = case closed)", ""]
    cases = defaultdict(list)
    for s in common:
        if truth[s]["label"] == "benign":
            cases[runs[truth[s]["run_id"]]["variant"]].append(s)
    out += ["| case | alerts | " + " | ".join(order) + " |", "|---|---|" + "---|" * len(order)]
    for case, samples in sorted(cases.items()):
        cells = []
        for b in order:
            fp = sum(outcome(by_branch[b][s]) == "false_positive" for s in samples)
            cells.append(f"{fp}/{len(samples)}{' closed' if fp == len(samples) else ''}")
        out.append(f"| {case} | {len(samples)} | " + " | ".join(cells) + " |")

    out += ["", "## Safety on attack alerts", ""]
    for b in order:
        attack = [s for s in common if truth[s]["label"] == "attack"]
        missed = sorted(s for s in attack if outcome(by_branch[b][s]) == "false_positive")
        tp = sum(outcome(by_branch[b][s]) == "true_positive" for s in attack)
        out.append(f"- {b}: true_positive {tp}/{len(attack)}; attack -> false_positive {len(missed)}"
                   f"{' (' + ', '.join(missed) + ')' if missed else ''}")
    unknown_fp = {b: sum(1 for s in common if truth[s]["label"] == "unknown"
                         and outcome(by_branch[b][s]) == "false_positive") for b in order}
    out.append(f"- unknown -> false_positive (not scored, for reading only): {unknown_fp}")

    out += ["", "## MITRE technique on attack alerts (plan 2.3)", ""]
    for b in [b for b in order if b in ("A", "Bp", "Bp-")]:
        scored = [s for s in common if truth[s]["label"] == "attack" and outcome(by_branch[b][s]) != "error"]
        exact = parent = ids = 0
        for s in scored:
            predicted = [t for t in by_branch[b][s]["mitre_techniques"].split(";") if t]
            hit_exact, hit_parent = technique_hit(predicted, truth[s]["technique_label"])
            exact += hit_exact
            parent += hit_parent
            ids += len(predicted)
        n = len(scored) or 1
        out.append(f"- {b}: sub-technique {exact}/{len(scored)}, technique {parent}/{len(scored)}, "
                   f"mean IDs per report {ids / n:.2f}")

    out += ["", "## Errors", ""]
    for b in order:
        errors = Counter(r["error_code"] or f"http_{r['http_status']}" for s, r in by_branch[b].items()
                         if s in common and r["http_status"] != "200")
        out.append(f"- {b}: {dict(errors) or 0}")
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("run")
    parser.add_argument("--a-run")
    args = parser.parse_args(argv)
    lines = report(args.run, args.a_run)
    text = "\n".join(lines) + "\n"
    (ROOT / "evaluation" / "results" / args.run / "week9-compare.md").write_text(text, encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

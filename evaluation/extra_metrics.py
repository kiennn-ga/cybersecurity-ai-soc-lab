"""Week 8 metrics not covered by summarize_results.py, from one holdout run (default: the
primary run holdout-ds-masked). Reads result and label files only; calls nothing.

    python -B evaluation/extra_metrics.py [run]

- severity: exact match and within one level, against severity_label (scenario-table-v1),
  on attack/benign alerts that got an answer (plan 1.5; protocol 3: not a basis for conclusions);
- detection by run: attack runs with at least one attack alert, benign runs that raised an
  alert (plan 1.5, counted by run, not by alert);
- activities: the same counts per activity_id (protocol 1.2), next to the per-alert ones;
- writes evaluation/enrichment_ablation.csv: B- and B side by side per alert (plan, day 5).
"""

import argparse
import csv
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "evaluation"))
from summarize_results import outcome, wilson  # noqa: E402

LEVELS = ("low", "medium", "high", "critical")
CORRECT = {("attack", "true_positive"), ("benign", "false_positive")}
ABLATION_COLUMNS = (
    "sample_id", "rule_id", "label", "case_type", "run_id", "verdict_B-", "verdict_B", "changed",
    "correct_B-", "correct_B", "enrichment_status_B", "rows_used_B", "evidence_ctx_B",
)


def read(path: Path) -> list[dict]:
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def severity_lines(calls: list[dict], truth: dict[str, dict]) -> list[str]:
    out = ["## Severity vs severity_label (attack/benign alerts with an answer)"]
    for branch in ("A", "B-", "B"):
        rows = [r for r in calls if r["branch"] == branch and r["label"] in ("attack", "benign")
                and r["http_status"] == "200" and r["severity"] in LEVELS]
        gaps = [abs(LEVELS.index(r["severity"]) - LEVELS.index(truth[r["sample_id"]]["severity_label"]))
                for r in rows]
        exact = sum(1 for g in gaps if g == 0)
        near = sum(1 for g in gaps if g <= 1)
        by_label = {lab: Counter(r["severity"] for r in rows if r["label"] == lab) for lab in ("attack", "benign")}
        out.append(f"- {branch}: exact {wilson(exact, len(gaps))}; within one level {wilson(near, len(gaps))}; "
                   f"given on attack {dict(by_label['attack'])}, on benign {dict(by_label['benign'])}")
    return out


def detection_lines(runs: dict[str, dict], truth: list[dict]) -> list[str]:
    holdout = {k: r for k, r in runs.items() if r["split"] == "holdout"}
    attack_hits = {t["run_id"] for t in truth if t["label"] == "attack" and t["run_id"] in holdout}
    benign_hits = {t["run_id"] for t in truth if t["label"] == "benign" and t["run_id"] in holdout}
    attack = sorted(k for k, r in holdout.items() if r["run_kind"] == "attack")
    benign = sorted(k for k, r in holdout.items() if r["run_kind"] == "benign")
    silent_attack = [k for k in attack if k not in attack_hits]
    silent_benign = [k for k in benign if k not in benign_hits]
    return ["## Detection by run (rules, before triage)",
            f"- attack runs with an attack alert: {wilson(len(attack) - len(silent_attack), len(attack))}; "
            f"none: {', '.join(silent_attack) or '-'}",
            f"- benign runs that raised an alert: {wilson(len(benign) - len(silent_benign), len(benign))}; "
            f"none: {', '.join(silent_benign) or '-'}"]


def activity_lines(calls: list[dict], truth: dict[str, dict]) -> list[str]:
    out = ["## Activities (alerts grouped by activity_id)"]
    for label in ("attack", "benign", "unknown"):
        ids = [s for s, t in truth.items() if t["label"] == label]
        out.append(f"- {label}: {len(ids)} alerts in {len({truth[s]['activity_id'] for s in ids})} activities")
    for branch in ("A", "B-", "B"):
        parts = []
        for label in ("attack", "benign"):
            groups: dict[str, list[dict]] = defaultdict(list)
            for r in calls:
                if r["branch"] == branch and r["label"] == label:
                    groups[truth[r["sample_id"]]["activity_id"]].append(r)
            every = sum(1 for g in groups.values() if all((label, outcome(r)) in CORRECT for r in g))
            some = sum(1 for g in groups.values() if any((label, outcome(r)) in CORRECT for r in g))
            parts.append(f"{label} every alert correct {wilson(every, len(groups))}, "
                         f"at least one {wilson(some, len(groups))}")
        out.append(f"- {branch}: " + "; ".join(parts))
    return out


def ablation(calls: list[dict], truth: dict[str, dict]) -> tuple[list[dict], list[str]]:
    by = {(r["sample_id"], r["branch"]): r for r in calls if r["branch"] in ("B-", "B")}
    rows = []
    for sample in sorted({s for s, _ in by}):
        minus, full = by.get((sample, "B-")), by.get((sample, "B"))
        if minus is None or full is None:
            continue
        v_minus, v_full = outcome(minus), outcome(full)
        label = full["label"]
        rows.append({
            "sample_id": sample, "rule_id": full["rule_id"], "label": label, "case_type": full["case_type"],
            "run_id": truth[sample]["run_id"], "verdict_B-": v_minus, "verdict_B": v_full,
            "changed": "yes" if v_minus != v_full else "no",
            "correct_B-": "yes" if (label, v_minus) in CORRECT else ("n/a" if label == "unknown" else "no"),
            "correct_B": "yes" if (label, v_full) in CORRECT else ("n/a" if label == "unknown" else "no"),
            "enrichment_status_B": full["enrichment_status"], "rows_used_B": full["rows_used"],
            "evidence_ctx_B": full["evidence_ctx"],
        })
    moves = Counter((r["label"], r["verdict_B-"], r["verdict_B"]) for r in rows if r["changed"] == "yes")
    lines = [f"## Enrichment ablation (B- -> B, same alerts): {len(rows)} alerts, "
             f"{sum(1 for r in rows if r['changed'] == 'yes')} changed"]
    lines += [f"- {label}: {a} -> {b}: {n}" for (label, a, b), n in sorted(moves.items())]
    cited = [int(r["evidence_ctx_B"] or 0) for r in rows]
    lines.append(f"- B answers citing ctx-n: {sum(1 for c in cited if c)}/{len(rows)}, "
                 f"ctx evidence items in total {sum(cited)}")
    return rows, lines


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("run", nargs="?", default="holdout-ds-masked")
    args = parser.parse_args(argv)
    calls = [r for r in read(ROOT / "evaluation" / "results" / args.run / "calls.csv") if r["attempt"] == "1"]
    runs = {r["run_id"]: r for r in read(ROOT / "evaluation" / "splits.csv")}
    truth_rows = [t for t in read(ROOT / "evaluation" / "ground_truth.csv") if runs[t["run_id"]]["split"] == "holdout"]
    truth = {t["sample_id"]: t for t in truth_rows}
    rows, ablation_lines = ablation(calls, truth)
    out = ROOT / "evaluation" / "enrichment_ablation.csv"
    with out.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=ABLATION_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)
    print(f"# {args.run}")
    print("\n".join(severity_lines(calls, truth) + detection_lines(runs, truth_rows)
                    + activity_lines(calls, truth) + ablation_lines))
    print(f"wrote {out.relative_to(ROOT)} ({len(rows)} rows)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

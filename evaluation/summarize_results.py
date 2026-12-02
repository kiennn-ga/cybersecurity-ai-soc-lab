"""Summarise one evaluation run (evaluation/results/<name>/calls.csv).

Counting follows docs/week8-eval-protocol.md, section 5.1: confusion matrix per branch
with errors as their own column, conclusive answers scored only on attack/benign
labels, and k/n with a Wilson 95% interval instead of a bare percentage.

    python -B evaluation/summarize_results.py tuning-ds-1
"""

import argparse
import csv
import math
import statistics
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VERDICTS = ("true_positive", "false_positive", "needs_context", "error")


def wilson(k: int, n: int, z: float = 1.96) -> str:
    if n == 0:
        return "-"
    p = k / n
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return f"{k}/{n} [{max(0, centre - half):.2f}-{min(1, centre + half):.2f}]"


def pct(values: list[int], q: float) -> int | str:
    if not values:
        return "-"
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, max(0, math.ceil(q * len(ordered)) - 1))]


def outcome(row: dict) -> str:
    return row["verdict"] if row["http_status"] == "200" else "error"


def summarise(rows: list[dict]) -> list[str]:
    out = []
    for branch in [b for b in ("A", "B-", "B") if any(r["branch"] == b for r in rows)]:
        rs = [r for r in rows if r["branch"] == branch]
        out.append(f"\n## Branch {branch}: {len(rs)} calls")
        out.append("| label | " + " | ".join(VERDICTS) + " |")
        out.append("|---|" + "---|" * len(VERDICTS))
        for label in ("attack", "benign", "unknown"):
            counts = Counter(outcome(r) for r in rs if r["label"] == label)
            out.append(f"| {label} | " + " | ".join(str(counts[v]) for v in VERDICTS) + " |")
        labelled = [r for r in rs if r["label"] in ("attack", "benign")]
        conclusive = [r for r in labelled if outcome(r) in ("true_positive", "false_positive")]
        correct = sum(1 for r in conclusive if (r["label"], outcome(r)) in
                      (("attack", "true_positive"), ("benign", "false_positive")))
        missed = sum(1 for r in labelled if (r["label"], outcome(r)) == ("attack", "false_positive"))
        out.append(f"- correct among conclusive (attack/benign): {wilson(correct, len(conclusive))}")
        out.append(f"- conclusive rate on attack/benign: {wilson(len(conclusive), len(labelled))}; "
                   f"missed attacks (attack -> false_positive): {missed}")
        for case in ("variant", "base", "benign"):
            sub = [r for r in labelled if r["case_type"] == case]
            ok = sum(1 for r in sub if (r["label"], outcome(r)) in
                     (("attack", "true_positive"), ("benign", "false_positive")))
            if sub:
                out.append(f"- correct conclusions, case_type={case}: {wilson(ok, len(sub))}")
        errors = Counter(r["error_code"] or f"http_{r['http_status']}" for r in rs if r["http_status"] != "200")
        out.append(f"- errors: {dict(errors) or 0}; provider errors: "
                   f"{dict(Counter(r['provider_error'] for r in rs if r.get('provider_error'))) or 0}")
        if branch != "A":
            prov = [int(r["provider_ms"]) for r in rs if r.get("provider_ms") and r.get("provider_http") == "200"]
            rest = [int(r["rest_ms"]) for r in rs if r["rest_ms"]]
            total = [int(r["total_ms"]) for r in rs]
            out.append(f"- provider ms (200 only) median {statistics.median(prov) if prov else '-'}, "
                       f"p95 {pct(prov, 0.95)}; REST ms median {statistics.median(rest) if rest else '-'}, "
                       f"p95 {pct(rest, 0.95)}; request ms median {statistics.median(total)}, p95 {pct(total, 0.95)}")
            tokens = [(int(r["prompt_tokens"]), int(r["completion_tokens"]), int(r["cached_tokens"] or 0))
                      for r in rs if r.get("prompt_tokens")]
            if tokens:
                out.append(f"- tokens: prompt {sum(t[0] for t in tokens)} (cached {sum(t[2] for t in tokens)}), "
                           f"completion {sum(t[1] for t in tokens)} over {len(tokens)} answered calls; "
                           f"served models {dict(Counter(r['served_model'] for r in rs if r['served_model']))}")
            if branch == "B":
                out.append(f"- enrichment: {dict(Counter(r['enrichment_status'] for r in rs))}; "
                           f"answers citing ctx-n: {sum(1 for r in rs if r['evidence_ctx'] not in ('', '0'))}")
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("name")
    args = parser.parse_args(argv)
    path = ROOT / "evaluation" / "results" / args.name / "calls.csv"
    rows = list(csv.DictReader(path.open(encoding="utf-8")))
    print(f"# {args.name}: {len(rows)} calls")
    print("\n".join(summarise(rows)))
    return 0


if __name__ == "__main__":
    sys.exit(main())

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


CORRECT = (("attack", "true_positive"), ("benign", "false_positive"))


def c1_lines(rs: list[dict], inert: set[str] | None) -> list[str]:
    """Correct conclusions on variant + benign alerts (C1), with and without inert payloads."""
    if inert is None:
        return []
    sub = [r for r in rs if r["label"] in ("attack", "benign") and r["case_type"] in ("variant", "benign")]
    ok = lambda xs: sum(1 for r in xs if (r["label"], outcome(r)) in CORRECT)
    kept = [r for r in sub if r["sample_id"] not in inert]
    flagged = [r for r in sub if r["sample_id"] in inert]
    return [f"- C1 set (variant + benign): all {wilson(ok(sub), len(sub))}; without inert-by-design "
            f"{wilson(ok(kept), len(kept))}; inert-by-design only {wilson(ok(flagged), len(flagged))}"]


BENIGN_OUTCOMES = ("false_positive", "needs_context", "true_positive", "error")


def benign_lines(rs: list[dict], groups: dict[str, tuple[str, str]] | None) -> list[str]:
    """Benign alerts as false_positive / needs_context / true_positive / error, by ambiguity
    group and by rule (protocol 5.8). Only true_positive on a benign alert is a serious error."""
    if not groups:
        return []
    sub = [r for r in rs if r["label"] == "benign" and r["sample_id"] in groups]

    def line(name: str, xs: list[dict]) -> str:
        counts = Counter(outcome(r) for r in xs)
        return f"  - {name} (n={len(xs)}): " + " / ".join(str(counts[v]) for v in BENIGN_OUTCOMES)

    out = ["- benign by ambiguity, " + " / ".join(BENIGN_OUTCOMES) + ":"]
    for group in ("ambiguous", "clear", "plain"):
        members = [r for r in sub if groups[r["sample_id"]][0] == group]
        if members:
            out.append(line(group, members))
    for rule, group in sorted({groups[r["sample_id"]][::-1] for r in sub}):
        out.append(line(f"{rule} {group}", [r for r in sub if groups[r["sample_id"]] == (group, rule)]))
    return out


def benign_groups(root: Path = ROOT) -> dict[str, tuple[str, str]] | None:
    """sample_id -> (group, rule_id) for benign alerts. group is the ambiguity of the hard
    benign case (evaluation/benign_cases.csv), 'ambiguous' for runs marked
    report_as_ambiguous in evaluation/holdout_deviations.csv, and 'plain' for ordinary benign
    scripts. None when no alert comes from a hard benign case."""
    ev = root / "evaluation"
    with (ev / "benign_cases.csv").open(encoding="utf-8") as handle:
        ambiguity = {r["variant"]: r["ambiguity"] for r in csv.DictReader(handle)}
    as_ambiguous = set()
    if (ev / "holdout_deviations.csv").is_file():
        with (ev / "holdout_deviations.csv").open(encoding="utf-8") as handle:
            as_ambiguous = {r["run_id"] for r in csv.DictReader(handle) if r["action"] == "report_as_ambiguous"}
    with (ev / "splits.csv").open(encoding="utf-8") as handle:
        runs = {r["run_id"]: r for r in csv.DictReader(handle)}
    with (ev / "ground_truth.csv").open(encoding="utf-8") as handle:
        truth = [r for r in csv.DictReader(handle) if r["label"] == "benign"]
    groups, hard = {}, False
    for row in truth:
        group = ambiguity.get(runs[row["run_id"]]["variant"], "plain")
        hard = hard or group != "plain"
        if row["run_id"] in as_ambiguous:
            group = "ambiguous"
        groups[row["sample_id"]] = (group, row["rule_id"])
    return groups if hard else None


def hybrid(rows: list[dict], llm: str, a_rows: list[dict] | None = None) -> list[str]:
    """Secondary analysis, designed after the tuning run: A decides when it concludes,
    otherwise the LLM branch answers. Not one of C1-C3."""
    a = {r["sample_id"]: r for r in (a_rows if a_rows is not None else rows) if r["branch"] == "A"}
    b = {r["sample_id"]: r for r in rows if r["branch"] == llm}
    samples = sorted(set(a) & set(b))
    if not samples:
        return []
    merged = []
    for s in samples:
        source = a[s] if outcome(a[s]) in ("true_positive", "false_positive") else b[s]
        merged.append({**b[s], "verdict": source["verdict"], "http_status": source["http_status"],
                       "case_type": a[s]["case_type"], "label": a[s]["label"]})
    out = [f"\n## Hybrid A->{llm} (secondary analysis, designed after tuning): {len(merged)} alerts",
           "| label | " + " | ".join(VERDICTS) + " |", "|---|" + "---|" * len(VERDICTS)]
    for label in ("attack", "benign", "unknown"):
        counts = Counter(outcome(r) for r in merged if r["label"] == label)
        out.append(f"| {label} | " + " | ".join(str(counts[v]) for v in VERDICTS) + " |")
    unknown_fp = sum(1 for r in merged if (r["label"], outcome(r)) == ("unknown", "false_positive"))
    a_unknown_fp = sum(1 for s in samples if (a[s]["label"], outcome(a[s])) == ("unknown", "false_positive"))
    missed = sum(1 for r in merged if (r["label"], outcome(r)) == ("attack", "false_positive"))
    out.append(f"- cost: unknown -> false_positive {unknown_fp} (A alone: {a_unknown_fp}); "
               f"missed attacks {missed}; LLM calls needed {sum(1 for s in samples if outcome(a[s]) == 'needs_context')}")
    return out


def summarise(rows: list[dict], inert: set[str] | None = None, a_rows: list[dict] | None = None,
              benign: dict[str, tuple[str, str]] | None = None) -> list[str]:
    out = []
    for branch in [b for b in ("A", "B-", "B", "Bp-", "Bp") if any(r["branch"] == b for r in rows)]:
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
        out += c1_lines(rs, inert)
        out += benign_lines(rs, benign)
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
            if branch in ("B", "Bp"):
                out.append(f"- enrichment: {dict(Counter(r['enrichment_status'] for r in rs))}; "
                           f"answers citing ctx-n: {sum(1 for r in rs if r['evidence_ctx'] not in ('', '0'))}")
    for llm in ("B-", "B", "Bp-", "Bp"):
        if any(r["branch"] == llm for r in rows):
            out += hybrid(rows, llm, a_rows)
    return out


def inert_samples(root: Path = ROOT) -> set[str] | None:
    """sample_ids of attack alerts from runs whose variant is inert by design, or None
    when no alert's (scenario, variant) is in evaluation/inert_variants.csv."""
    import inert_payloads

    flags = inert_payloads.load(root / "evaluation" / "inert_variants.csv")
    with (root / "evaluation" / "splits.csv").open(encoding="utf-8") as handle:
        runs = {r["run_id"]: r for r in csv.DictReader(handle)}
    with (root / "evaluation" / "ground_truth.csv").open(encoding="utf-8") as handle:
        truth = list(csv.DictReader(handle))
    known, inert = False, set()
    for row in truth:
        run = runs[row["run_id"]]
        flag = flags.get((run["scenario"], run["variant"]))
        known = known or flag is not None
        if flag and row["label"] == "attack":
            inert.add(row["sample_id"])
    return inert if known else None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("name")
    parser.add_argument("--a-run", help="take branch A from another run of the same alerts (A is deterministic)")
    args = parser.parse_args(argv)

    def read(name):
        with (ROOT / "evaluation" / "results" / name / "calls.csv").open(encoding="utf-8") as handle:
            return list(csv.DictReader(handle))

    rows = read(args.name)
    a_rows = read(args.a_run) if args.a_run else None
    inert = inert_samples()
    print(f"# {args.name}: {len(rows)} calls" + (f"; branch A for the hybrid from {args.a_run}" if args.a_run else ""))
    if inert is None:
        print("Inert-by-design flags: none of these runs is in evaluation/inert_variants.csv")
    print("\n".join(summarise(rows, inert, a_rows, benign_groups())))
    return 0


if __name__ == "__main__":
    sys.exit(main())

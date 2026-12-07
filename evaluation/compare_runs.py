"""Compare two or more runs of the same alerts, per branch: how often the verdict changes.

Used for the stability metric (docs/ke-hoach-tuan-8.md, section 1.5) and for the
protocol's run-to-run variation f (docs/week8-eval-protocol.md, section 5.1): the share
of alerts whose verdict differs in at least one run, among alerts answered in all runs.
Errors are counted separately and never as a verdict change.

    python -B evaluation/compare_runs.py tuning-ds-1 tuning-ds-2
"""

import argparse
import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def masking(name: str) -> str:
    """The run's --mask-markers flag; runs made before the flag existed were unmasked."""
    path = ROOT / "evaluation" / "results" / name / "config.json"
    return json.loads(path.read_text(encoding="utf-8")).get("mask_markers", "off") if path.is_file() else "unknown"


def load(name: str) -> dict[tuple[str, str], list[dict]]:
    rows = csv.DictReader((ROOT / "evaluation" / "results" / name / "calls.csv").open(encoding="utf-8"))
    by_key: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for row in rows:
        by_key[(row["sample_id"], row["branch"])].append(row)
    return by_key


def compare(names: list[str]) -> list[str]:
    runs = [load(n) for n in names]
    keys = set.intersection(*(set(r) for r in runs))
    out = []
    for branch in sorted({b for _, b in keys}, key=lambda b: ("A", "B-", "B", "Bp-", "Bp").index(b) if b in ("A", "B-", "B", "Bp-", "Bp") else 9):
        samples = sorted(s for s, b in keys if b == branch)
        answered, changed, any_error = 0, 0, 0
        transitions: Counter = Counter()
        by_label: Counter = Counter()
        for sample in samples:
            # Every attempt of every run counts as one observation.
            obs = [row for run in runs for row in run[(sample, branch)]]
            if any(row["http_status"] != "200" for row in obs):
                any_error += 1
                continue
            answered += 1
            verdicts = [row["verdict"] for row in obs]
            if len(set(verdicts)) > 1:
                changed += 1
                transitions[" -> ".join(verdicts)] += 1
                by_label[obs[0]["label"]] += 1
        rate = f"{changed}/{answered} = {changed / answered:.3f}" if answered else "-"
        out.append(f"## Branch {branch}: {len(samples)} alerts in all runs")
        out.append(f"- verdict changed (f): {rate}; alerts with an error in at least one run: {any_error}")
        if changed:
            out.append(f"- changed by label: {dict(by_label)}")
            for transition, n in transitions.most_common():
                out.append(f"  - {transition}: {n}")
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("names", nargs="+", help="two or more result folder names")
    args = parser.parse_args(argv)
    if len(args.names) < 2:
        parser.error("need at least two runs")
    print(f"# {' vs '.join(args.names)}")
    print("Marker masking: " + ", ".join(f"{name}={masking(name)}" for name in args.names))
    print("\n".join(compare(args.names)))
    return 0


if __name__ == "__main__":
    sys.exit(main())

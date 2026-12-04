"""List suspect words still present in what a run sent (or, with --mock, would have sent)
to the model. Inputs only: it never reads verdicts. Offline, reads the local reports file.

    python -B evaluation/run_triage_eval.py --split holdout --name scan-1 --mock --branches B-,B
    python -B evaluation/scan_markers.py scan-1

Run it on the holdout inputs before the pattern list is committed and tagged
(docs/week8-eval-protocol.md, section 5). Output quotes log text: keep it local.
"""

import argparse
import csv
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

import marker_redactor

ROOT = Path(__file__).resolve().parents[1]
WORD = re.compile(r"[\w.-]")


def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)
    elif isinstance(value, dict):
        for item in value.values():
            yield from strings(item)


def scan(reports: Path, labels: dict[str, str], words: list[str]) -> dict[str, Counter]:
    """Suspect token -> number of messages containing it, per label."""
    suspect = re.compile("|".join(map(re.escape, words)), re.IGNORECASE)
    found: dict[str, Counter] = defaultdict(Counter)
    for line in reports.read_text(encoding="utf-8").splitlines():
        report = json.loads(line)
        messages = report.get("mock_sent") or [c["sent"] for c in report.get("provider", []) if c.get("sent")]
        for message in messages:
            data = json.loads(message)
            view = [data["context"], [row["fields"] for row in data["enrichment"].get("rows", [])]]
            tokens = set()
            for text in strings(view):
                for match in suspect.finditer(text):
                    # The whole word around the hit, so phrases with diacritics and
                    # spaces ("mô phỏng") are reported too.
                    start, end = match.start(), match.end()
                    while start and WORD.match(text[start - 1]):
                        start -= 1
                    while end < len(text) and WORD.match(text[end]):
                        end += 1
                    tokens.add(text[start:end])
            for token in tokens:
                found[token][labels.get(report["sample_id"], "?")] += 1
    return found


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("name", help="run name under evaluation/results/")
    args = parser.parse_args(argv)
    labels = {r["sample_id"]: r["label"] for r in
              csv.DictReader((ROOT / "evaluation" / "ground_truth.csv").open(encoding="utf-8"))}
    found = scan(ROOT / ".local" / "eval" / "results" / args.name / "reports.jsonl", labels,
                 marker_redactor.MarkerConfig().suspect_words)
    for token, counts in sorted(found.items(), key=lambda item: item[0].casefold()):
        print(f"{token[:90]}  {dict(counts)}")
    print(f"{len(found)} distinct suspect tokens")
    return 0


if __name__ == "__main__":
    sys.exit(main())

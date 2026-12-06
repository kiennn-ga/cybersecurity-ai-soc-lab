"""Blind scoring of holdout reports for C2 (docs/week8-eval-protocol.md, section 4).

Three steps, each refusing to run before the previous one is complete:

    python -B evaluation/blind_scoring.py export holdout-ds-masked
        -> .local/eval/blind/<run>/sheet.md (alert payload + report, branch hidden) and
           scores.csv to fill in (R1-R4, 1-5). The key (code -> sample, branch) is
           key.json in the same folder: do not open it before unblind.
    python -B evaluation/blind_scoring.py rescore holdout-ds-masked
        -> after scores.csv is complete: 10 of the reports again, under new codes,
           in rescore_sheet.md / rescore.csv (score without looking at scores.csv).
    python -B evaluation/blind_scoring.py unblind holdout-ds-masked
        -> after rescore.csv is complete: delta_score, per-branch means, C2 for B vs A
           and B vs B-; writes evaluation/results/<run>/blind_scores.csv.

Protocol section 4: the report loses `source` (and `enrichment`), evidence becomes
`field: value` without source/ref, sample_id becomes a random code. More than 120
reports -> 40 alerts stratified by (rule, label), all three reports of each alert.
Every random choice uses the blind_scoring seed of evaluation/run_config.json.
Alerts where a branch has no report (HTTP error) are left out of the draw.
Output quotes log text: everything except the final scores stays under .local/.
"""

import argparse
import csv
import json
import math
import random
import statistics
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BRANCHES = ("A", "B-", "B")
CRITERIA = ("R1", "R2", "R3", "R4")
MAX_REPORTS = 120
SAMPLE_ALERTS = 40
RESCORE = 10
MIN_PAIRS = 20
# Bookkeeping fields of the alert row that say nothing about the activity.
HIDDEN_FIELDS = {
    "event_key", "key_material", "key_method", "soc_raw_sha256", "soc_record_id", "soc_host_norm",
    "soc_time_text", "soc_channel", "adapter_version", "schema_version", "normalization_status",
    "candidate_alert", "_time",
}
SCORE_COLUMNS = ("code", *CRITERIA, "note")


def folder(run: str) -> Path:
    return ROOT / ".local" / "eval" / "blind" / run


def seed() -> int:
    return json.loads((ROOT / "evaluation" / "run_config.json").read_text(encoding="utf-8"))["seeds"]["blind_scoring"]


def rng(purpose: str) -> random.Random:
    return random.Random(f"{seed()}-{purpose}")


def load_reports(run: str) -> dict[tuple[str, str], dict]:
    reports = {}
    path = ROOT / ".local" / "eval" / "results" / run / "reports.jsonl"
    for line in path.read_text(encoding="utf-8").splitlines():
        record = json.loads(line)
        if record.get("attempt", 1) == 1:
            reports[(record["sample_id"], record["branch"])] = record
    return reports


def load_truth() -> dict[str, dict]:
    with (ROOT / "evaluation" / "splits.csv").open(encoding="utf-8") as handle:
        runs = {r["run_id"]: r for r in csv.DictReader(handle)}
    with (ROOT / "evaluation" / "ground_truth.csv").open(encoding="utf-8") as handle:
        return {r["sample_id"]: r for r in csv.DictReader(handle) if runs[r["run_id"]]["split"] == "holdout"}


def load_alerts(path: Path) -> dict[str, dict]:
    lines = path.read_text(encoding="utf-8").splitlines()[1:]
    return {a["event_key"]: a for a in (json.loads(line)["result"] for line in lines)}


def stratified(pool: dict[str, tuple[str, str]], size: int, draw: random.Random) -> list[str]:
    """At least one per (rule, label) stratum, the rest in proportion (largest remainder)."""
    strata: dict[tuple[str, str], list[str]] = defaultdict(list)
    for sample, key in pool.items():
        strata[key].append(sample)
    keys = sorted(strata)
    total = len(pool)
    if size >= total:
        return sorted(pool)
    quota = {k: 1 for k in keys}
    spare = size - len(keys)
    shares = {k: spare * (len(strata[k]) - 1) / (total - len(keys)) for k in keys}
    for k in keys:
        quota[k] += min(math.floor(shares[k]), len(strata[k]) - 1)
    for k in sorted(keys, key=lambda k: shares[k] - math.floor(shares[k]), reverse=True):
        if sum(quota.values()) == size:
            break
        if quota[k] < len(strata[k]):
            quota[k] += 1
    chosen = []
    for k in keys:
        chosen += draw.sample(sorted(strata[k]), quota[k])
    return sorted(chosen)


def render(code: str, alert: dict, body: dict) -> str:
    payload = [f"- {k}: {v}" for k, v in sorted(alert.items(), key=lambda kv: kv[0].casefold())
               if k not in HIDDEN_FIELDS and v not in ("", "N/A", None)]
    evidence = [f"- {e.get('field')}: {e.get('value')}" for e in body.get("evidence", [])]
    steps = [f"{n}. {s}" for n, s in enumerate(body.get("next_steps", []), start=1)]
    return "\n".join([
        f"## {code}", "", "### Alert payload", "", *payload, "", "### Report", "",
        f"- severity: {body.get('severity')}", f"- verdict: {body.get('verdict')}", "",
        f"**Summary.** {body.get('summary', '')}", "", "**Evidence**", "", *evidence, "",
        "**Next steps**", "", *steps, "", "---", "",
    ])


def write_sheet(path: Path, title: str, items: list[tuple[str, str]]) -> None:
    rubric = (ROOT / "docs" / "week8-eval-protocol.md").read_text(encoding="utf-8")
    table = rubric[rubric.index("| Tiêu chí | 1 | 3 | 5 |"):rubric.index("**Quy trình chấm mù:**")].strip()
    path.write_text(f"# {title}\n\nĐiểm 1–5 cho từng tiêu chí, ghi vào file CSV cùng tên mã.\n\n{table}\n\n---\n\n"
                    + "".join(text for _, text in items), encoding="utf-8")


def write_scores(path: Path, codes: list[str]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=SCORE_COLUMNS)
        writer.writeheader()
        writer.writerows({"code": c} for c in codes)


def read_scores(path: Path) -> dict[str, dict[str, int]]:
    """code -> criterion -> score; fails unless every row holds four integers 1-5."""
    scores, problems = {}, []
    with path.open(encoding="utf-8-sig", newline="") as handle:
        for row in csv.DictReader(handle):
            values = {}
            for criterion in CRITERIA:
                raw = (row.get(criterion) or "").strip()
                if raw not in ("1", "2", "3", "4", "5"):
                    problems.append(f"{row['code']} {criterion}={raw!r}")
                else:
                    values[criterion] = int(raw)
            scores[row["code"]] = values
    if problems:
        raise SystemExit(f"{path.name}: {len(problems)} missing or invalid scores, e.g. {', '.join(problems[:5])}")
    return scores


def export(run: str) -> None:
    out = folder(run)
    if (out / "key.json").exists():
        raise SystemExit(f"{out.relative_to(ROOT)}/key.json exists; export runs once per run")
    config = json.loads((ROOT / "evaluation" / "results" / run / "config.json").read_text(encoding="utf-8"))
    if config["split"] != "holdout" or config.get("repeat", 1) != 1:
        raise SystemExit("blind scoring takes the single holdout run with all three branches")
    reports = load_reports(run)
    truth = load_truth()
    alerts = load_alerts(ROOT / config["alert_set"]["file"].replace("\\", "/"))
    samples = sorted({s for s, _ in reports})
    complete = [s for s in samples if all(reports.get((s, b), {}).get("http_status") == 200 for b in BRANCHES)]
    left_out = sorted(set(samples) - set(complete))
    pool = {s: (truth[s]["rule_id"], truth[s]["label"]) for s in complete}
    chosen = complete if 3 * len(complete) <= MAX_REPORTS else stratified(pool, SAMPLE_ALERTS, rng("select"))

    pairs = [(s, b) for s in chosen for b in BRANCHES]
    codes = [f"R{n}" for n in rng("codes").sample(range(1000, 10000), len(pairs) + RESCORE)]
    key = {code: {"sample_id": s, "branch": b} for code, (s, b) in zip(codes, pairs)}
    order = list(key)
    rng("order").shuffle(order)

    out.mkdir(parents=True, exist_ok=True)
    items = [(c, render(c, alerts[truth[key[c]["sample_id"]]["event_key"]], reports[(key[c]["sample_id"], key[c]["branch"])]["body"]))
             for c in order]
    write_sheet(out / "sheet.md", f"Chấm mù {run}: {len(order)} báo cáo", items)
    write_scores(out / "scores.csv", order)
    (out / "key.json").write_text(json.dumps({
        "run": run, "seed": seed(), "created_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "selected_alerts": chosen, "left_out_no_report": left_out, "spare_codes": codes[len(pairs):],
        "codes": key}, indent=2), encoding="utf-8")
    print(f"{len(chosen)} alerts x 3 branches = {len(order)} reports -> {out.relative_to(ROOT)}/sheet.md")
    print(f"left out (a branch has no report): {', '.join(left_out) or 'none'}")
    print("fill scores.csv; do not open key.json until unblind")


def rescore(run: str) -> None:
    out = folder(run)
    if (out / "rescore_key.json").exists():
        raise SystemExit("rescore sheet already written")
    read_scores(out / "scores.csv")
    key = json.loads((out / "key.json").read_text(encoding="utf-8"))
    picked = rng("rescore").sample(sorted(key["codes"]), RESCORE)
    new = dict(zip(key["spare_codes"], picked))
    order = list(new)
    rng("rescore-order").shuffle(order)
    reports = load_reports(run)
    truth = load_truth()
    config = json.loads((ROOT / "evaluation" / "results" / run / "config.json").read_text(encoding="utf-8"))
    alerts = load_alerts(ROOT / config["alert_set"]["file"].replace("\\", "/"))
    items = []
    for code in order:
        target = key["codes"][new[code]]
        items.append((code, render(code, alerts[truth[target["sample_id"]]["event_key"]],
                                   reports[(target["sample_id"], target["branch"])]["body"])))
    write_sheet(out / "rescore_sheet.md", f"Chấm lại {run}: {RESCORE} báo cáo (không xem scores.csv)", items)
    write_scores(out / "rescore.csv", order)
    (out / "rescore_key.json").write_text(json.dumps(new, indent=2), encoding="utf-8")
    print(f"{RESCORE} reports -> {out.relative_to(ROOT)}/rescore_sheet.md; fill rescore.csv without opening scores.csv")


def c2(name: str, mine: dict[str, float], other: dict[str, float], delta: float) -> list[str]:
    paired = sorted(set(mine) & set(other))
    if not paired:
        return [f"- {name}: no pairs"]
    diff = statistics.mean(mine[s] for s in paired) - statistics.mean(other[s] for s in paired)
    higher = sum(1 for s in paired if mine[s] > other[s])
    enough = len(paired) >= MIN_PAIRS
    passed = diff >= 0.5 and diff > delta and higher >= 0.6 * len(paired)
    verdict = "insufficient sample" if not enough else ("PASS" if passed else "not met")
    return [f"- {name}: pairs {len(paired)}, mean difference {diff:+.3f} (needs >= 0.5 and > delta {delta:.3f}), "
            f"higher in {higher}/{len(paired)} pairs (needs >= {math.ceil(0.6 * len(paired))}) -> {verdict}"]


def unblind(run: str) -> None:
    out = folder(run)
    scores = read_scores(out / "scores.csv")
    again = read_scores(out / "rescore.csv")
    key = json.loads((out / "key.json").read_text(encoding="utf-8"))
    rekey = json.loads((out / "rescore_key.json").read_text(encoding="utf-8"))
    mean = lambda values: statistics.mean(values.values())  # noqa: E731
    delta = statistics.mean(abs(mean(again[c]) - mean(scores[rekey[c]])) for c in rekey)
    truth = load_truth()
    per_branch: dict[str, dict[str, float]] = defaultdict(dict)
    rows = []
    for code, target in key["codes"].items():
        s, b = target["sample_id"], target["branch"]
        per_branch[b][s] = mean(scores[code])
        rows.append({"sample_id": s, "branch": b, "rule_id": truth[s]["rule_id"], "label": truth[s]["label"],
                     **scores[code], "score": f"{per_branch[b][s]:.2f}"})
    lines = [f"# Blind scoring {run}: {len(key['codes'])} reports, {len(key['selected_alerts'])} alerts",
             f"- delta_score (mean |rescore - score| over {len(rekey)} reports): {delta:.3f}"]
    for b in BRANCHES:
        values = per_branch[b]
        by_criterion = {c: statistics.mean(r[c] for r in rows if r["branch"] == b) for c in CRITERIA}
        lines.append(f"- {b}: mean {statistics.mean(values.values()):.3f} over {len(values)}; "
                     + ", ".join(f"{c} {v:.2f}" for c, v in by_criterion.items()))
    lines += c2("C2 B vs A", per_branch["B"], per_branch["A"], delta)
    lines += c2("context B vs B-", per_branch["B"], per_branch["B-"], delta)
    for label in ("attack", "benign", "unknown"):
        ids = {s for s in key["selected_alerts"] if truth[s]["label"] == label}
        if ids:
            lines.append(f"- {label} ({len(ids)} alerts): " + ", ".join(
                f"{b} {statistics.mean(per_branch[b][s] for s in ids):.2f}" for b in BRANCHES))
    target = ROOT / "evaluation" / "results" / run / "blind_scores.csv"
    with target.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=("sample_id", "branch", "rule_id", "label", *CRITERIA, "score"))
        writer.writeheader()
        writer.writerows(sorted(rows, key=lambda r: (r["sample_id"], BRANCHES.index(r["branch"]))))
    (ROOT / "evaluation" / "results" / run / "blind_summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("step", choices=("export", "rescore", "unblind"))
    parser.add_argument("run", help="result folder name, e.g. holdout-ds-masked")
    args = parser.parse_args(argv)
    {"export": export, "rescore": rescore, "unblind": unblind}[args.step](args.run)
    return 0


if __name__ == "__main__":
    sys.exit(main())

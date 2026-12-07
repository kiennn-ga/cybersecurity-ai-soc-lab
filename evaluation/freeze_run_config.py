"""Write (or check) evaluation/run_config.json: the configuration frozen by tag eval-week8-frozen.

Plan section 1.6 and protocol sections 4 and 6: before the first holdout triage run, record
the hashes of the SPL, baseline, prompt, identity redaction, marker masking and label files,
the model and enrichment settings, the shuffle seeds, the stability subset and the holdout
runs to be made. The file lists come from run_triage_eval.py, so every run's config.json
can be compared with this one.

    python -B evaluation/freeze_run_config.py            # write; refuses to overwrite
    python -B evaluation/freeze_run_config.py --check    # before each holdout run: exit 1 on drift

Write once, commit, then tag eval-week8-frozen. Never rewrite it after the tag.
"""

import argparse
import csv
import json
import math
import random
import secrets
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "evaluation"))
import run_triage_eval as rte  # noqa: E402

OUTPUT = ROOT / "evaluation" / "run_config.json"
TAG = "eval-week8-frozen"
ALERTS = ROOT / ".local" / "eval" / "alerts-holdout.jsonl"
NAMES = ROOT / ".local" / "redact-names.json"
TRIAGE_SEED = 8                 # runner default; the tuning runs used it too
STABILITY_SIZE = 20
# Code that turns runner output into the reported numbers, on top of the runner's own list.
EXTRA_FILES = (
    "evaluation/run_triage_eval.py", "evaluation/summarize_results.py", "evaluation/summarize_safety.py",
    "evaluation/compare_runs.py", "evaluation/classify_rejections.py", "evaluation/check_labels.py",
    "evaluation/label_holdout.py", "evaluation/inert_payloads.py", "evaluation/scan_markers.py",
    "evaluation/holdout_deviations.csv", "evaluation/cd_runs.csv", "docs/week8-eval-protocol.md",
)


def stability_subset(seed: int, size: int, split: str = "holdout") -> list[str]:
    """Holdout alerts labelled attack or benign, stratified by (rule, label): every stratum
    gets at least one alert, the rest is shared in proportion (largest remainder).
    Week 9 draws the holdout 2 subset with split="holdout2" (run_config_week9.json)."""
    runs = {r["run_id"]: r for r in csv.DictReader((ROOT / "evaluation" / "splits.csv").open(encoding="utf-8"))}
    strata: dict[tuple[str, str], list[str]] = defaultdict(list)
    for row in csv.DictReader((ROOT / "evaluation" / "ground_truth.csv").open(encoding="utf-8")):
        if runs[row["run_id"]]["split"] == split and row["label"] in ("attack", "benign"):
            strata[(row["rule_id"], row["label"])].append(row["sample_id"])
    keys = sorted(strata)
    total = sum(len(strata[k]) for k in keys)
    if size < len(keys) or size > total:
        raise SystemExit(f"stability size must be between {len(keys)} and {total}")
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
    rng = random.Random(seed)
    chosen = []
    for k in keys:
        chosen += rng.sample(sorted(strata[k]), quota[k])
    return sorted(chosen)


def current(seeds: dict, subset: list[str]) -> dict:
    env = rte.load_env()
    env["BASELINE_PROFILE"] = "week8"
    files = sorted(set(rte.HASHED_FILES) | set(EXTRA_FILES))
    meta = json.loads(ALERTS.read_text(encoding="utf-8").splitlines()[0]).get("_meta", {})
    names = json.loads(NAMES.read_text(encoding="utf-8")) if NAMES.is_file() else {}
    markers = rte.marker_redactor.MarkerConfig()
    sample_ids = ",".join(subset)
    base = "python -B evaluation/run_triage_eval.py --split holdout"
    return {
        "tag": TAG,
        "prompt_version": rte.llm_client.PROMPT_VERSION,
        "settings": {k: env.get(k, "") for k in rte.SETTINGS},
        "files_sha256": {f: rte.sha256(ROOT / f) for f in files},
        "marker_patterns": {"version": markers.version, "sha256": markers.sha256},
        "alert_set": {"file": ".local/eval/alerts-holdout.jsonl", "sha256": rte.sha256(ALERTS),
                      "alerts": len(ALERTS.read_text(encoding="utf-8").splitlines()) - 1, "built": meta},
        "names_file": {"file": ".local/redact-names.json", "sha256": rte.sha256(NAMES),
                       "entries": sum(len(v) for v in names.values())},
        "seeds": seeds,
        "stability_subset": {"rule": "holdout attack+benign alerts, stratified by (rule_id, label), "
                                     "at least 1 per stratum, rest proportional",
                             "size": len(subset), "sample_ids": subset},
        "planned_runs": [
            {"name": "holdout-ds-masked", "purpose": "primary C1-C3 (protocol 5.3)",
             "command": f"{base} --name holdout-ds-masked --branches A,B-,B --mask-markers on --seed {seeds['triage']}"},
            {"name": "holdout-ds-unmasked", "purpose": "secondary, masking off (protocol 5.3)",
             "command": f"{base} --name holdout-ds-unmasked --branches B-,B --mask-markers off --seed {seeds['triage']}"},
            {"name": "holdout-ds-stability", "purpose": "f, 3 attempts on the primary configuration (protocol 5.1, 5.3)",
             "command": f"{base} --name holdout-ds-stability --branches B-,B --mask-markers on --repeat 3 "
                        f"--seed {seeds['triage']} --sample-ids {sample_ids}"},
        ],
    }


def drift(frozen: dict, now: dict, path: str = "") -> list[str]:
    if isinstance(frozen, dict) and isinstance(now, dict):
        out = []
        for key in sorted(set(frozen) | set(now)):
            out += drift(frozen.get(key), now.get(key), f"{path}.{key}" if path else key)
        return out
    return [] if frozen == now else [f"{path}: frozen {frozen!r}, now {now!r}"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="compare the working tree with run_config.json")
    parser.add_argument("--stability-size", type=int, default=STABILITY_SIZE)
    args = parser.parse_args(argv)

    if args.check:
        frozen = json.loads(OUTPUT.read_text(encoding="utf-8"))
        now = current(frozen["seeds"], frozen["stability_subset"]["sample_ids"])
        keep = ("frozen_at_utc", "note")
        problems = drift({k: v for k, v in frozen.items() if k not in keep}, now)
        recomputed = stability_subset(frozen["seeds"]["stability_subset"], frozen["stability_subset"]["size"])
        if recomputed != frozen["stability_subset"]["sample_ids"]:
            problems.append("stability_subset: no longer reproduced from its seed and the label files")
        for problem in problems:
            print(f"DRIFT {problem}", file=sys.stderr)
        print("FAIL_RUN_CONFIG" if problems else "PASS_RUN_CONFIG")
        return 1 if problems else 0

    if OUTPUT.exists():
        raise SystemExit(f"{OUTPUT.relative_to(ROOT)} exists; it is written once before {TAG}")
    errors, _ = rte.check_labels.check(ROOT / "evaluation" / "splits.csv", ROOT / "evaluation" / "ground_truth.csv")
    if errors:
        raise SystemExit("label files fail check_labels.py")
    seeds = {"triage": TRIAGE_SEED, "stability_subset": secrets.randbelow(2**31),
             "blind_scoring": secrets.randbelow(2**31)}
    subset = stability_subset(seeds["stability_subset"], args.stability_size)
    config = {"frozen_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
              "note": "Written once before tag eval-week8-frozen (plan 1.6, protocol 4 and 6). "
                      "Check before each holdout run with freeze_run_config.py --check.",
              **current(seeds, subset)}
    missing = [f for f, h in config["files_sha256"].items() if h == "missing"]
    if missing or config["alert_set"]["sha256"] == "missing":
        raise SystemExit(f"missing inputs: {missing or [config['alert_set']['file']]}")
    OUTPUT.write_text(json.dumps(config, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {OUTPUT.relative_to(ROOT)}: {len(config['files_sha256'])} files, seeds {seeds}, "
          f"stability subset {len(subset)} alerts")
    return 0


if __name__ == "__main__":
    sys.exit(main())

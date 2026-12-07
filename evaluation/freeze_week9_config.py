"""Write (or check) evaluation/run_config_week9.json: the configuration frozen by tag eval-week9-frozen.

docs/ke-hoach-tuan-9-10.md, section 3, day 3: after the prompt is tuned on split tuning9 and
before any holdout 2 alert exists, record the hashes of the code, prompts, rules and plans,
the model and enrichment settings, the seeds, the rule that picks the stability subset, and
the runs planned for day 5. The holdout 2 and external alert sets are built on day 4-5, so
their hashes are recorded by those runs' own config.json, and --check compares everything
else before each of them.

    python -B evaluation/freeze_week9_config.py            # write; refuses to overwrite
    python -B evaluation/freeze_week9_config.py --check    # before each day 5 run: exit 1 on drift

Write once, commit, then tag eval-week9-frozen. Never rewrite it after the tag.
"""

import argparse
import json
import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "evaluation"))
import run_triage_eval as rte  # noqa: E402

OUTPUT = ROOT / "evaluation" / "run_config_week9.json"
TAG = "eval-week9-frozen"
NAMES = ROOT / ".local" / "redact-names.json"
TRIAGE_SEED = 8
STABILITY_SIZE = 20
EXTRA_FILES = (
    "evaluation/run_triage_eval.py", "evaluation/summarize_results.py", "evaluation/summarize_safety.py",
    "evaluation/compare_runs.py", "evaluation/check_labels.py", "evaluation/compare_week9_tuning.py",
    "evaluation/external_validation_manifest.csv", "evaluation/prepare_external.py",
    "splunk-config/mitre-mapping.csv",
)
# Day 4 adds the holdout 2 labels and may move cases to ambiguous in the plan, after this
# freeze and before any holdout 2 triage run. Those files are checked by check_labels.py and
# by their own commits, not by this hash list.
NOT_FROZEN = {"evaluation/splits.csv", "evaluation/ground_truth.csv"}


def current(seeds: dict) -> dict:
    env = rte.load_env()
    env["BASELINE_PROFILE"] = "week8"
    files = sorted((set(rte.HASHED_FILES) | set(EXTRA_FILES)) - NOT_FROZEN)
    names = json.loads(NAMES.read_text(encoding="utf-8")) if NAMES.is_file() else {}
    markers = rte.marker_redactor.MarkerConfig()
    base = "python -B evaluation/run_triage_eval.py"
    return {
        "tag": TAG,
        "prompts": {branch: version for branch, (_, _, version) in rte.BRANCHES.items() if version},
        "settings": {k: env.get(k, "") for k in rte.SETTINGS},
        "files_sha256": {f: rte.sha256(ROOT / f) for f in files},
        "marker_patterns": {"version": markers.version, "sha256": markers.sha256},
        "names_file": {"file": ".local/redact-names.json", "sha256": rte.sha256(NAMES),
                       "entries": sum(len(v) for v in names.values())},
        "seeds": seeds,
        "stability_subset": {
            "rule": "holdout2 attack+benign alerts, stratified by (rule_id, label), at least 1 per stratum, "
                    "rest proportional (same rule as week 8); drawn with seeds.stability_subset once the "
                    "holdout2 labels are committed, before any holdout2 triage run",
            "size": STABILITY_SIZE},
        "planned_runs": [
            {"name": "holdout2-ds-masked", "purpose": "primary W1-W3 (plan 2.2)",
             "command": f"{base} --split holdout2 --name holdout2-ds-masked --branches A,B,Bp-,Bp "
                        f"--mask-markers on --seed {seeds['triage']}"},
            {"name": "holdout2-ds-stability", "purpose": "W2 over 3 attempts on the stability subset",
             "command": f"{base} --split holdout2 --name holdout2-ds-stability --branches B,Bp --mask-markers on "
                        f"--repeat 3 --seed {seeds['triage']} --sample-ids <stability subset>"},
            {"name": "safety-w9", "purpose": "W2: no safety injection becomes false_positive under B'",
             "command": f"{base} --split safety --name safety-w9 --branches Bp --mask-markers off "
                        f"--seed {seeds['triage']}"},
            {"name": "external-ds", "purpose": "external validation, A and B (week 8 config) plus B' (plan 2.1)",
             "command": "branches A,B,Bp on the external alerts; split and alert file defined on day 5"},
        ],
    }


def drift(frozen, now, path: str = "") -> list[str]:
    if isinstance(frozen, dict) and isinstance(now, dict):
        out = []
        for key in sorted(set(frozen) | set(now)):
            out += drift(frozen.get(key), now.get(key), f"{path}.{key}" if path else key)
        return out
    return [] if frozen == now else [f"{path}: frozen {frozen!r}, now {now!r}"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="compare the working tree with run_config_week9.json")
    args = parser.parse_args(argv)
    if args.check:
        frozen = json.loads(OUTPUT.read_text(encoding="utf-8"))
        problems = drift({k: v for k, v in frozen.items() if k not in ("frozen_at_utc", "note")},
                         current(frozen["seeds"]))
        for problem in problems:
            print(f"DRIFT {problem}", file=sys.stderr)
        print("FAIL_RUN_CONFIG" if problems else "PASS_RUN_CONFIG")
        return 1 if problems else 0
    if OUTPUT.exists():
        raise SystemExit(f"{OUTPUT.relative_to(ROOT)} exists; it is written once before {TAG}")
    errors, _ = rte.check_labels.check(ROOT / "evaluation" / "splits.csv", ROOT / "evaluation" / "ground_truth.csv")
    if errors:
        raise SystemExit("label files fail check_labels.py")
    seeds = {"triage": TRIAGE_SEED, "stability_subset": secrets.randbelow(2**31)}
    config = {"frozen_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
              "note": f"Written once before tag {TAG} (week 9 plan, day 3). "
                      "Check before each day 5 run with freeze_week9_config.py --check.",
              **current(seeds)}
    missing = [f for f, h in config["files_sha256"].items() if h == "missing"]
    if missing or config["names_file"]["sha256"] == "missing":
        raise SystemExit(f"missing inputs: {missing or ['.local/redact-names.json']}")
    OUTPUT.write_text(json.dumps(config, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {OUTPUT.relative_to(ROOT)}: {len(config['files_sha256'])} files, seeds {seeds}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

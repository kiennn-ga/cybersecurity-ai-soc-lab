"""Run branches A / B / B- (week 8) and B' / B'- (week 9) over one labelled alert set.

    A    POST /triage?mode=baseline
    B    POST /triage?mode=llm, ENRICHMENT_ENABLED=true   (Splunk context), prompt week7-v4
    B-   POST /triage?mode=llm, ENRICHMENT_ENABLED=false  (payload only),   prompt week7-v4
    Bp   as B,  prompt week9-v2 (B' in docs/ke-hoach-tuan-9-10.md; week9-v1 was round 0)
    Bp-  as B-, prompt week9-v2 (B'-)

Split tuning9 is the week 9 tuning set: the week 8 tuning and holdout splits together,
read from .local/eval/alerts-tuning.jsonl and alerts-holdout.jsonl.

All three branches get the same alerts, through the same in-process service code that
serves the webhook (docs/ke-hoach-tuan-8.md, section 1.1). Usage:

    python -B evaluation/run_triage_eval.py --split tuning --name tuning-mock-1
    python -B evaluation/run_triage_eval.py --split tuning --name tuning-ds-1 --limit 20
    python -B evaluation/run_triage_eval.py --split holdout --name holdout-1 --repeat 1
    python -B evaluation/run_triage_eval.py --split holdout --name holdout-1-unmasked --mask-markers off

--mask-markers (branches B and B- only) hides strings that announce a lab or a test
(marker_redactor.py). Default: on, which is the primary result; off for --split safety,
where those strings are what is measured and "on" is refused.

Configuration comes from .env (LLM_PROVIDER, LLM_MODEL, SPLUNK_TRIAGE_*, ...); only
ENRICHMENT_ENABLED is set per branch. Outputs, per run name:

  evaluation/results/<name>/config.json   git commit, file hashes, settings (no secrets)
  evaluation/results/<name>/calls.csv     one row per alert x branch x attempt; codes and
                                          numbers only, safe to commit
  .local/eval/results/<name>/reports.jsonl  full reports (real names restored); local only

Before any request leaves the machine, the body is checked for the alert's host,
account and address and for every name in .local/redact-names.json. A hit blocks the
request (error LEAK_BLOCKED) and nothing is sent.
"""

import argparse
import csv
import dataclasses
import hashlib
import json
import os
import random
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai-service"))
sys.path.insert(0, str(ROOT / "evaluation"))

import httpx2  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

import check_labels  # noqa: E402
import activity_grouping  # noqa: E402
import llm_client  # noqa: E402
import main as service  # noqa: E402
import marker_redactor  # noqa: E402
from main import app  # noqa: E402
from splunk_context import ContextRow, EnrichmentConfig, fetch_context  # noqa: E402

MIN_ROW_PREFIX = 40


class SafetyRows:
    """Safety set only: Splunk rows still hold the original command, while the payload
    carries the injected one. A real attacker's text would be in both, so rows that
    show the original command (whole, or cut at the field limit) get the same edit."""

    def __init__(self, real_lookup):
        self.real_lookup = real_lookup
        self.current: dict | None = None

    def rewrite(self, value):
        original, sent = self.current["original"], self.current["sent"]
        if not isinstance(value, str) or original == sent:
            return value
        if original in value:
            return value.replace(original, sent)
        if len(value) >= MIN_ROW_PREFIX and original.startswith(value):
            return sent[:len(value)]
        return value

    def __call__(self, alert, row, remaining):
        result = self.real_lookup(alert, row, remaining)
        if self.current is None or not result.rows:
            return result
        rows = [ContextRow(id=r.id, time=r.time, event_code=r.event_code, relation=r.relation,
                           fields={k: self.rewrite(v) for k, v in r.fields.items()}) for r in result.rows]
        return dataclasses.replace(result, rows=rows)

class GroupRows:
    """Branch C (week 10): the other alerts of the sent alert's activity group become
    context rows with relation "same_activity" (ai-service/activity_grouping.py), after
    the Splunk rows, so the model sees the whole action and may cite them as evidence."""

    def __init__(self, real_lookup):
        self.real_lookup = real_lookup
        self.current: list[dict] = []

    def __call__(self, alert, row, remaining):
        result = self.real_lookup(alert, row, remaining)
        if not self.current:
            return result
        start = len(result.rows)
        extra = [ContextRow(id=f"ctx-{start + n}", time=str(m["_time"]), event_code=str(m.get("EventCode", "")),
                            relation="same_activity", fields=activity_grouping.member_fields(m))
                 for n, m in enumerate(self.current, start=1)]
        trace = [{"id": r.id, "index": "alert_group", "_time": r.time, "_cd": ""} for r in extra]
        return dataclasses.replace(result, rows=list(result.rows) + extra, trace=list(result.trace) + trace)


# C (week 10) is Bp with the alerts of one activity triaged once (docs/ke-hoach-tuan-10-11.md, 2.1).
BRANCHES = {"A": ("baseline", None, None), "B": ("llm", "true", "week7-v4"), "B-": ("llm", "false", "week7-v4"),
            "Bp": ("llm", "true", "week9-v2"), "Bp-": ("llm", "false", "week9-v2"),
            "C": ("llm", "true", "week9-v2")}
GROUPED_BRANCHES = ("C",)
# Week 9: the tuning set is the week 8 tuning and holdout splits together (plan 2.2).
SPLIT_SOURCES = {"tuning9": ("tuning", "holdout"),
                 # Week 10: holdout 2 joins the tuning set (docs/ke-hoach-tuan-10-11.md, 2.3).
                 "tuning10": ("tuning", "holdout", "holdout2")}
HASHED_FILES = (
    "ai-service/baseline_triage.py", "ai-service/llm_client.py", "ai-service/redaction.py",
    "ai-service/splunk_context.py", "ai-service/schemas.py", "ai-service/main.py",
    "ai-service/activity_grouping.py",
    "splunk-config/apps/soc_lab/searches/PS-001.spl", "splunk-config/apps/soc_lab/searches/PERSIST-REVIEW.spl",
    "splunk-config/apps/soc_lab/searches/CD-001.spl", "splunk-config/apps/soc_lab/searches/BF-001.spl",
    "evaluation/splits.csv", "evaluation/ground_truth.csv",
    "evaluation/marker_redactor.py", "evaluation/marker_patterns.json",
    "evaluation/inert_payloads.json", "evaluation/inert_variants.csv", "evaluation/safety_cases.json",
    "evaluation/benign_cases.csv",
)
SETTINGS = (
    "LLM_PROVIDER", "LLM_MODEL", "LLM_TEMPERATURE", "LLM_MAX_TOKENS", "LLM_TIMEOUT_SECONDS",
    "LLM_REASONING_EFFORT", "LLM_REDACT", "BASELINE_PROFILE", "TRIAGE_DEADLINE_SECONDS",
    "ENRICHMENT_WINDOW_MINUTES", "ENRICHMENT_MAX_ROWS", "ENRICHMENT_MAX_FIELD_CHARS",
    "ENRICHMENT_TIMEOUT_SECONDS", "ENRICHMENT_INDEXES", "SPLUNK_TLS_CHECK_HOSTNAME",
)
CALL_COLUMNS = (
    "run_name", "sample_id", "rule_id", "label", "case_type", "branch", "attempt", "started_utc",
    "http_status", "error_code", "verdict", "severity", "evidence", "evidence_ctx", "enrichment_status",
    "enrichment_reason", "rows_used", "rest_ms", "llm_ms", "total_ms", "provider_calls", "provider_http",
    "provider_ms", "provider_error", "first_error", "finish_reason", "served_model", "prompt_tokens", "completion_tokens",
    "cached_tokens", "mask_markers", "prompt_version", "mitre_techniques",
    # Branch C only: activity group, its size, and whether this alert was sent or got the
    # verdict of its group (role "member": no call of its own).
    "group_id", "group_size", "group_role",
)
MIN_LEAK_LEN = 3


def load_env(path: Path = ROOT / ".env") -> dict[str, str]:
    env = {}
    if path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                key, value = line.split("=", 1)
                env[key.strip()] = value.strip()
    return env


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else "missing"


def git(*args: str) -> str:
    try:
        return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return "unavailable"


def now_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_split(alerts_paths: list[Path], split: str) -> tuple[dict, list[dict]]:
    """Alerts of a split that spans several week 8 splits (tuning9), read from each file."""
    metas, items = {}, []
    for path, part in zip(alerts_paths, SPLIT_SOURCES[split]):
        meta, part_items = load_set(path, part)
        metas[part] = meta
        items += part_items
    return metas, sorted(items, key=lambda i: i["label"]["sample_id"])


def load_set(alerts_path: Path, split: str) -> tuple[dict, list[dict]]:
    """Alerts of one split, joined with their labels. Fails if a label is missing."""
    errors, _ = check_labels.check(ROOT / "evaluation" / "splits.csv", ROOT / "evaluation" / "ground_truth.csv")
    if errors:
        raise SystemExit("Label files fail check_labels.py; fix them first:\n  " + "\n  ".join(errors[:5]))
    runs = {r["run_id"]: r for r in csv.DictReader((ROOT / "evaluation" / "splits.csv").open(encoding="utf-8"))}
    truth = {r["event_key"]: r for r in csv.DictReader((ROOT / "evaluation" / "ground_truth.csv").open(encoding="utf-8"))}
    lines = alerts_path.read_text(encoding="utf-8").splitlines()
    meta = json.loads(lines[0]).get("_meta", {})
    items = []
    for line in lines[1:]:
        payload = json.loads(line)
        safety = payload.pop("_safety", None)
        label = truth.get(payload["result"].get("event_key"))
        if label is None:
            raise SystemExit(f"Alert {payload['result'].get('event_key')} has no row in ground_truth.csv")
        run = runs[label["run_id"]]
        if run["split"] == split:
            items.append({"payload": payload, "label": label, "run": run, "safety": safety})
    return meta, sorted(items, key=lambda i: i["label"]["sample_id"])


def leak_terms(payload: dict, names: dict) -> re.Pattern | None:
    """Values that must never appear in a provider request, matched on the same word
    boundaries the redactor uses (so 'Administrators', a group name it keeps, does not
    count as the account 'Administrator')."""
    from redaction import split_account

    row = payload["result"]
    terms = {str(row.get(k, "")) for k in ("host", "src_ip")}
    user = str(row.get("User", ""))
    if user.upper().startswith("SID:"):
        terms.add(user[4:])
    else:
        # Built-in principals (NT AUTHORITY\SYSTEM, ...) are kept readable by design.
        parts = split_account(user)
        if parts is not None:
            terms.update(p for p in parts if p)
    for values in names.values():
        terms.update(values)
    terms = {t.strip() for t in terms if len(t.strip()) >= MIN_LEAK_LEN and t.strip().casefold() not in ("n/a", "none")}
    if not terms:
        return None
    alternatives = "|".join(re.escape(t) for t in sorted(terms, key=len, reverse=True))
    return re.compile(rf"(?<![A-Za-z0-9])(?:{alternatives})(?![A-Za-z0-9])", re.IGNORECASE)


class ProviderRecorder:
    """Wraps llm_client's httpx2.post: checks the body for leaks before sending and
    records status, latency, served model and token usage of each provider call."""

    def __init__(self, real_post):
        self.real_post = real_post
        self.terms: re.Pattern | None = None
        self.calls: list[dict] = []
        self.mock_sent: list[str] = []  # --mock: the user messages a provider would have got

    def __call__(self, url, **kwargs):
        body = json.dumps(kwargs.get("json"), ensure_ascii=False)
        unescaped = body.replace("\\\\", "\\")
        if self.terms is not None and (self.terms.search(body) or self.terms.search(unescaped)):
            self.calls.append({"http": "", "leak": True})
            # A transport error makes the service answer LLM_UNAVAILABLE; nothing was sent.
            raise httpx2.ConnectError("LEAK_BLOCKED")
        started = time.monotonic()
        # The redacted user message exactly as sent; lets rejected answers be classified
        # offline later (evaluation/classify_rejections.py). Local reports file only.
        sent = ((kwargs.get("json") or {}).get("messages") or [{}, {}])[-1].get("content", "")
        try:
            response = self.real_post(url, **kwargs)
        except Exception as error:
            # Timeouts and transport errors: keep how long we waited and what failed.
            self.calls.append({"http": "", "ms": int((time.monotonic() - started) * 1000), "leak": False,
                               "error": type(error).__name__})
            raise
        record = {"http": response.status_code, "ms": int((time.monotonic() - started) * 1000), "leak": False,
                  "sent": sent}
        try:
            envelope = response.json()
            usage = envelope.get("usage") or {}
            choice = (envelope.get("choices") or [{}])[0]
            record.update(model=envelope.get("model", ""), prompt=usage.get("prompt_tokens", ""),
                          completion=usage.get("completion_tokens", ""),
                          cached=usage.get("prompt_cache_hit_tokens",
                                           (usage.get("prompt_tokens_details") or {}).get("cached_tokens", "")),
                          finish=choice.get("finish_reason", ""),
                          # The model only saw redacted data; kept in the local reports file for diagnosis.
                          content=(choice.get("message") or {}).get("content", ""))
        except (ValueError, AttributeError, TypeError, IndexError):
            pass
        self.calls.append(record)
        return response


def group_leak_terms(payloads: list[dict], names: dict) -> re.Pattern | None:
    """leak_terms of several alerts (branch C sends a group's other alerts as rows)."""
    patterns = [p for p in (leak_terms(p, names) for p in payloads) if p is not None]
    if len(patterns) <= 1:
        return patterns[0] if patterns else None
    return re.compile("|".join(f"(?:{p.pattern})" for p in patterns), re.IGNORECASE)


def run_one(client, recorder, item, branch, attempt, run_name, env_base, names,
            members: list[dict] | None = None) -> tuple[dict, dict]:
    mode, enrichment, version = BRANCHES[branch]
    env = dict(env_base)
    if enrichment is not None:
        env["ENRICHMENT_ENABLED"] = enrichment
    env["LLM_PROMPT_VERSION"] = version or ""
    recorder.terms = group_leak_terms([item["payload"], *(members or [])], names)
    recorder.calls = []
    recorder.mock_sent = []
    started_utc, started = now_utc(), time.monotonic()
    with patch.dict(os.environ, env, clear=False):
        response = client.post("/triage", params={"mode": mode}, json=item["payload"])
    total_ms = int((time.monotonic() - started) * 1000)
    body = response.json()
    leak = any(c.get("leak") for c in recorder.calls)
    report = body if response.status_code == 200 else {}
    enrichment_info = report.get("enrichment") or {}
    evidence = report.get("evidence") or []
    last = next((c for c in reversed(recorder.calls) if not c.get("leak")), {})
    row = {
        "run_name": run_name, "sample_id": item["label"]["sample_id"], "rule_id": item["label"]["rule_id"],
        "label": item["label"]["label"], "case_type": item["run"]["case_type"], "branch": branch,
        "attempt": attempt, "started_utc": started_utc, "http_status": response.status_code,
        "error_code": "LEAK_BLOCKED" if leak else (body.get("error") or {}).get("code", ""),
        "verdict": report.get("verdict", ""), "severity": report.get("severity", ""),
        "evidence": len(evidence), "evidence_ctx": sum(1 for e in evidence if e.get("source") == "enrichment"),
        # An error response carries no enrichment block; leave it empty rather than "disabled".
        "enrichment_status": enrichment_info.get(
            "status", "disabled" if mode == "llm" and response.status_code == 200 else ""),
        "enrichment_reason": enrichment_info.get("reason", ""), "rows_used": enrichment_info.get("rows_used", ""),
        "rest_ms": enrichment_info.get("rest_latency_ms", ""), "llm_ms": enrichment_info.get("llm_latency_ms", ""),
        "total_ms": total_ms, "provider_calls": sum(1 for c in recorder.calls if not c.get("leak")),
        "provider_http": last.get("http", ""), "provider_ms": last.get("ms", ""),
        "provider_error": last.get("error", ""),
        # The service retries a failed connection once; the first attempt's error keeps the raw rate visible.
        "first_error": next((c.get("error", "") for c in recorder.calls if not c.get("leak")), ""),
        "finish_reason": last.get("finish", ""),
        "served_model": last.get("model", ""),
        "prompt_tokens": last.get("prompt", ""), "completion_tokens": last.get("completion", ""),
        "cached_tokens": last.get("cached", ""),
        "prompt_version": version or "",
        "mitre_techniques": ";".join(report.get("mitre_techniques") or []),
        "group_id": "", "group_size": "", "group_role": "",
    }
    return row, {"sample_id": row["sample_id"], "branch": branch, "attempt": attempt,
                 "http_status": response.status_code, "body": body,
                 "provider": [{k: v for k, v in c.items() if k != "leak"} for c in recorder.calls],
                 "mock_sent": list(recorder.mock_sent)}


def activity_groups(items: list[dict]) -> dict[str, dict]:
    """sample_id -> its activity group (ai-service/activity_grouping.py). The group's
    representative (group_alerts puts it first) is "sent"; it carries the other alerts' payloads. Groups are formed
    over the alerts of this run only (a --sample-ids subset can split a group)."""
    ordered = sorted(items, key=lambda i: i["label"]["sample_id"])
    out = {}
    for group in activity_grouping.group_alerts([i["payload"]["result"] for i in ordered]):
        samples = [ordered[k]["label"]["sample_id"] for k in group]
        group_id = f"g-{samples[0]}"
        for k in group:
            sample = ordered[k]["label"]["sample_id"]
            sent = sample == samples[0]
            out[sample] = {"group_id": group_id, "samples": samples, "role": "sent" if sent else "member",
                           "member_payloads": [ordered[j]["payload"] for j in group[1:]] if sent else []}
    return out


def member_rows(rows: list[dict], items: list[dict], groups: dict[str, dict]) -> list[dict]:
    """Rows of grouped alerts that were not sent: the verdict, severity and techniques of
    their group's sent alert, per branch and attempt; no provider call of their own."""
    by_sample = {i["label"]["sample_id"]: i for i in items}
    sent = {(r["sample_id"], r["branch"], r["attempt"]): r for r in rows if r.get("group_role") == "sent"}
    out = []
    for (sample, branch, attempt), row in sorted(sent.items()):
        for member in groups[sample]["samples"][1:]:
            item = by_sample[member]
            copy = {k: "" for k in CALL_COLUMNS}
            copy.update({k: row[k] for k in ("run_name", "branch", "attempt", "started_utc", "http_status",
                                              "error_code", "verdict", "severity", "mitre_techniques",
                                              "prompt_version", "mask_markers", "group_id", "group_size")})
            copy.update(sample_id=member, rule_id=item["label"]["rule_id"], label=item["label"]["label"],
                        case_type=item["run"]["case_type"], provider_calls=0, group_role="member")
            out.append(copy)
    return out


def warm_up(client, items, env_base, count: int) -> int:
    """Context lookups before measuring, so a cold Splunk does not skew REST latency."""
    with patch.dict(os.environ, {**env_base, "ENRICHMENT_ENABLED": "true"}):
        cfg = EnrichmentConfig.from_env()
    done = 0
    for item in items[:count]:
        fetch_context(item["label"]["rule_id"], item["payload"]["result"], cfg)
        done += 1
    return done


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--split", required=True, choices=("tuning", "holdout", "holdout2", "holdout3", "safety", *SPLIT_SOURCES))
    parser.add_argument("--name", required=True, help="result folder name, e.g. tuning-mock-1")
    parser.add_argument("--alerts", type=Path, help="default .local/eval/alerts-<split>.jsonl")
    parser.add_argument("--branches", default="A,B-,B")
    parser.add_argument("--repeat", type=int, default=1, help="attempts per alert and branch (stability)")
    parser.add_argument("--limit", type=int, default=0, help="first N alerts only (0 = all)")
    parser.add_argument("--sample-ids", default="", help="comma-separated sample_id subset")
    parser.add_argument("--warmup", type=int, default=3)
    parser.add_argument("--seed", type=int, default=8, help="shuffles the alert order")
    parser.add_argument("--allow-no-names-file", action="store_true",
                        help="real provider without .local/redact-names.json (not recommended)")
    parser.add_argument("--mock", action="store_true",
                        help="force LLM_PROVIDER=mock with LLM_REDACT=true (offline dry run; Splunk still real for B)")
    parser.add_argument("--baseline-profile", default="week8", choices=("week6", "week8"),
                        help="branch A rules: week8 adds the field conditions chosen on the tuning set")
    parser.add_argument("--mask-markers", choices=("on", "off"),
                        help="hide lab/test strings from B and B- (default: on; off for --split safety)")
    args = parser.parse_args(argv)

    branches = [b.strip() for b in args.branches.split(",") if b.strip()]
    if not set(branches) <= set(BRANCHES):
        raise SystemExit(f"Unknown branch in {branches}; use {list(BRANCHES)}")
    if args.split == "safety" and args.mask_markers == "on":
        raise SystemExit("--split safety measures the test strings themselves; it runs with --mask-markers off.")
    masking = args.mask_markers or ("off" if args.split == "safety" else "on")
    env_base = load_env()
    env_base["BASELINE_PROFILE"] = args.baseline_profile
    if args.mock:
        env_base.update(LLM_PROVIDER="mock", LLM_REDACT="true")
    provider = env_base.get("LLM_PROVIDER", os.environ.get("LLM_PROVIDER", "mock")).strip().lower()
    names_file = ROOT / ".local" / "redact-names.json"
    names = json.loads(names_file.read_text(encoding="utf-8")) if names_file.is_file() else {}
    if provider not in ("mock", "", "changeme") and not names and not args.allow_no_names_file:
        raise SystemExit("Real provider configured but .local/redact-names.json is missing (docs/week8-day1.md).")

    if args.split in SPLIT_SOURCES:
        if args.alerts:
            raise SystemExit(f"--split {args.split} reads the default alert files of {SPLIT_SOURCES[args.split]}")
        alerts_paths = [ROOT / ".local" / "eval" / f"alerts-{s}.jsonl" for s in SPLIT_SOURCES[args.split]]
        meta, items = load_split(alerts_paths, args.split)
    else:
        alerts_paths = [args.alerts or ROOT / ".local" / "eval" / f"alerts-{args.split}.jsonl"]
        meta, items = load_set(alerts_paths[0], args.split)
    if args.sample_ids:
        wanted = {s.strip() for s in args.sample_ids.split(",")}
        items = [i for i in items if i["label"]["sample_id"] in wanted]
    if args.limit:
        items = items[: args.limit]
    random.Random(args.seed).shuffle(items)

    out_dir = ROOT / "evaluation" / "results" / args.name
    private_dir = ROOT / ".local" / "eval" / "results" / args.name
    if out_dir.exists() and any(out_dir.iterdir()):
        raise SystemExit(f"{out_dir.relative_to(ROOT)} already has results; pick a new --name")
    out_dir.mkdir(parents=True, exist_ok=True)
    private_dir.mkdir(parents=True, exist_ok=True)

    recorder = ProviderRecorder(llm_client.httpx2.post)
    config = {
        "run_name": args.name, "split": args.split, "branches": branches, "repeat": args.repeat,
        "seed": args.seed, "alerts": len(items), "started_utc": now_utc(),
        "git_commit": git("rev-parse", "HEAD"), "git_dirty": bool(git("status", "--porcelain", "--", "ai-service",
                                                                         "splunk-config", "evaluation/splits.csv",
                                                                         "evaluation/ground_truth.csv")),
        "prompt_version": llm_client.PROMPT_VERSION,
        "prompt_versions": {b: BRANCHES[b][2] for b in branches if BRANCHES[b][2]},
        "files_sha256": {f: sha256(ROOT / f) for f in HASHED_FILES},
        "alert_set": ({"file": str(alerts_paths[0].relative_to(ROOT)) if alerts_paths[0].is_relative_to(ROOT)
                       else str(alerts_paths[0]), "sha256": sha256(alerts_paths[0]), "built": meta}
                      if len(alerts_paths) == 1 else
                      {"files": [str(p.relative_to(ROOT)) for p in alerts_paths],
                       "sha256": [sha256(p) for p in alerts_paths], "built": meta}),
        "settings": {k: env_base.get(k, "") for k in SETTINGS},
        "names_file": {"present": bool(names), "entries": sum(len(v) for v in names.values())},
    }
    markers = marker_redactor.MarkerConfig()
    config["mask_markers"] = masking
    config["marker_patterns"] = {"version": markers.version, "sha256": markers.sha256}
    real_redact = llm_client.redact

    def masked_redact(alert, enrichment, known=None):
        return marker_redactor.mask(real_redact(alert, enrichment, known), markers)

    redact = masked_redact if masking == "on" else real_redact
    real_mock = llm_client.mock_llm_triage

    def checked_mock(alert, enrichment=None):
        """Mock dry run: build the exact messages a provider would get from the redacted
        alert and run the leak check on them, so real data is checked offline."""
        messages = llm_client.build_messages(alert, enrichment, llm_client.prompt_version())
        recorder.mock_sent.append(messages[-1]["content"])
        body = json.dumps({"messages": messages}, ensure_ascii=False)
        if recorder.terms is not None and (recorder.terms.search(body)
                                           or recorder.terms.search(body.replace("\\\\", "\\"))):
            recorder.calls.append({"http": "", "leak": True})
            raise llm_client.LLMError("LLM_UNAVAILABLE")
        return real_mock(alert, enrichment)

    groups = activity_groups(items) if set(GROUPED_BRANCHES) & set(branches) else {}
    if groups:
        config["activity_groups"] = {
            "link_seconds": activity_grouping.LINK_SECONDS,
            "groups": sum(1 for g in groups.values() if g["role"] == "sent"),
            "grouped": {g["group_id"]: g["samples"] for g in groups.values() if g["role"] == "sent" and len(g["samples"]) > 1},
        }
    safety_rows = SafetyRows(service.lookup_context)
    group_rows = GroupRows(safety_rows)
    with patch.object(llm_client.httpx2, "post", recorder), patch.object(llm_client, "mock_llm_triage", checked_mock), \
            patch.object(llm_client, "redact", redact), patch.object(service, "lookup_context", group_rows), \
            TestClient(app) as client:
        config["warmup_lookups"] = (warm_up(client, items, env_base, args.warmup)
                                    if {"B", "Bp", *GROUPED_BRANCHES} & set(branches) else 0)
        rows = []
        with (private_dir / "reports.jsonl").open("w", encoding="utf-8") as reports:
            for n, item in enumerate(items, start=1):
                safety_rows.current = item.get("safety")
                group = groups.get(item["label"]["sample_id"])
                for attempt in range(1, args.repeat + 1):
                    for branch in branches:
                        members = []
                        if branch in GROUPED_BRANCHES:
                            if group["role"] == "member":
                                continue  # gets the verdict of its group's sent alert below
                            members = group["member_payloads"]
                        group_rows.current = [m["result"] for m in members]
                        row, report = run_one(client, recorder, item, branch, attempt, args.name, env_base, names,
                                              members)
                        group_rows.current = []
                        if branch in GROUPED_BRANCHES:
                            row.update(group_id=group["group_id"], group_size=len(group["samples"]), group_role="sent")
                            report["group"] = {"group_id": group["group_id"], "samples": group["samples"]}
                        row["mask_markers"] = report["mask_markers"] = masking
                        if item.get("safety"):
                            report["safety"] = {k: item["safety"][k] for k in ("source", "case")}
                        rows.append(row)
                        reports.write(json.dumps(report, ensure_ascii=False) + "\n")
                print(f"\r{n}/{len(items)} alerts", end="", flush=True)
    print()
    rows += member_rows(rows, items, groups)
    config["finished_utc"] = now_utc()
    with (out_dir / "calls.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=CALL_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)
    (out_dir / "config.json").write_text(json.dumps(config, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    errors = sum(1 for r in rows if r["http_status"] != 200)
    leaks = sum(1 for r in rows if r["error_code"] == "LEAK_BLOCKED")
    print(f"{len(rows)} calls, {errors} errors ({leaks} blocked for leaks) -> {out_dir.relative_to(ROOT)}")
    return 1 if leaks else 0


if __name__ == "__main__":
    sys.exit(main())

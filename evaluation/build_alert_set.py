"""Build an alert set for week 8 evaluation by running the four core detections over a
time range (docs/ke-hoach-tuan-8.md, section 1.2).

The alerts are exactly what each saved search would have sent as a webhook row, so the
runner can replay them through POST /triage. Raw rows contain lab host names, accounts
and command lines, so they are written under .local/ only. What is safe to commit (event
keys, times, rule ids) goes into splits.csv / ground_truth.csv later.

    python -B evaluation/build_alert_set.py --name tuning \
        --earliest 2026-10-01T00:00:00Z --latest 2026-12-01T00:00:00Z
    python -B evaluation/build_alert_set.py --name holdout --slice-minutes 5 \
        --earliest <on a 5-minute boundary> --latest <on a 5-minute boundary>

The holdout set is searched in aligned 5-minute slices (protocol 5.8), so CD-001's dedup
only merges events inside one slice, as in the scheduled search (-7m@m to -2m@m).

Read-only: oneshot searches with the admin account from .env (the triage reader is
capped at one hour per search). Writes .local/eval/alerts-<name>.jsonl and prints a
summary grouped into time clusters, for labelling against the run logs.
"""

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import httpx2

ROOT = Path(__file__).resolve().parents[1]
SEARCHES = ROOT / "splunk-config" / "apps" / "soc_lab" / "searches"
RULES = ("PS-001", "PERSIST-REVIEW", "CD-001", "BF-001")
OUT_DIR = ROOT / ".local" / "eval"
CLUSTER_GAP_SECONDS = 600


def load_env() -> dict[str, str]:
    env = {}
    for line in (ROOT / ".env").read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            key, value = line.split("=", 1)
            env[key.strip()] = value.strip()
    return env


def iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def to_epoch(text: str) -> float:
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()


def windows(earliest: float, latest: float, slice_seconds: int) -> list[tuple[float, float]]:
    """Search windows. 0 = one window for the whole range (as the tuning set was built).

    Otherwise consecutive, non-overlapping slices aligned to the epoch, like the scheduled
    searches that only ever see a few minutes (CD-001 dedups within one search, BF-001 bins
    5-minute buckets). Both ends must sit on a slice boundary, so no slice reaches outside
    the requested range and every event falls in exactly one slice.
    """
    if not slice_seconds:
        return [(earliest, latest)]
    if earliest % slice_seconds or latest % slice_seconds:
        raise SystemExit(f"--earliest and --latest must be multiples of {slice_seconds // 60} minutes")
    return [(t, t + slice_seconds) for t in range(int(earliest), int(latest), slice_seconds)]


def run_detection(client: httpx2.Client, env: dict, rule: str, earliest: float, latest: float) -> list[dict]:
    spl = (SEARCHES / f"{rule}.spl").read_text(encoding="utf-8").strip()
    response = client.post(
        f"https://127.0.0.1:{env.get('SPLUNK_MGMT_PORT', '8089')}/services/search/jobs",
        auth=(env["SPLUNK_USERNAME"], env["SPLUNK_PASSWORD"]),
        data={"search": spl if spl.startswith("|") else "search " + spl, "exec_mode": "oneshot",
              "output_mode": "json", "count": "0", "earliest_time": f"{earliest:.3f}",
              "latest_time": f"{latest:.3f}"},
        timeout=600,
    )
    response.raise_for_status()
    rows = response.json().get("results", [])
    for row in rows:
        # The webhook carries _time as epoch text; ad hoc oneshot returns ISO. Use the
        # epoch text the SPL itself computed, as the saved search payload does.
        row["_time"] = row.get("soc_time_text", row.get("_time"))
    return rows


def spl_hashes() -> dict[str, str]:
    return {rule: hashlib.sha256((SEARCHES / f"{rule}.spl").read_bytes()).hexdigest() for rule in RULES}


def clusters(alerts: list[dict]) -> list[list[dict]]:
    groups: list[list[dict]] = []
    for alert in sorted(alerts, key=lambda a: float(a["_time"])):
        if groups and float(alert["_time"]) - float(groups[-1][-1]["_time"]) <= CLUSTER_GAP_SECONDS \
                and alert.get("host") == groups[-1][-1].get("host"):
            groups[-1].append(alert)
        else:
            groups.append([alert])
    return groups


def feature(alert: dict) -> str:
    """A short, human-readable hint of what the alert is about (local output only)."""
    rule = alert["rule_id"]
    if rule == "BF-001":
        return f"user={alert.get('User')} src={alert.get('src_ip')} failed={alert.get('failed_events')}"
    if rule == "PERSIST-REVIEW":
        return f"{alert.get('activity_type')} task={alert.get('TaskName')} obj={str(alert.get('TargetObject'))[-60:]}"
    if rule == "CD-001":
        return f"{alert.get('signal')} src={str(alert.get('Image')).split(chr(92))[-1]} access={alert.get('GrantedAccess')}"
    return f"EC{alert.get('EventCode')} {str(alert.get('CommandLine'))[:90]!r}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--name", required=True, help="tuning or holdout")
    parser.add_argument("--earliest", required=True, help="UTC, e.g. 2026-10-01T00:00:00Z")
    parser.add_argument("--latest", required=True)
    parser.add_argument("--slice-minutes", type=int, default=0,
                        help="search in aligned slices of this many minutes (holdout: 5); 0 = one window")
    args = parser.parse_args(argv)

    env = load_env()
    earliest, latest = to_epoch(args.earliest), to_epoch(args.latest)
    client = httpx2.Client(verify=_ssl_context())
    alerts = []
    slices = windows(earliest, latest, args.slice_minutes * 60)
    for rule in RULES:
        for start, end in slices:
            alerts += run_detection(client, env, rule, start, end)

    keys = [a.get("event_key") for a in alerts]
    duplicates = len(keys) - len(set(keys))
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out = OUT_DIR / f"alerts-{args.name}.jsonl"
    with out.open("w", encoding="utf-8") as handle:
        meta = {"_meta": {"name": args.name, "earliest": args.earliest, "latest": args.latest,
                          "built_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                          "slice_minutes": args.slice_minutes, "slices": len(slices),
                          "spl_sha256": spl_hashes(), "alerts": len(alerts)}}
        handle.write(json.dumps(meta) + "\n")
        for alert in sorted(alerts, key=lambda a: (float(a["_time"]), a["rule_id"])):
            handle.write(json.dumps({"result": alert}, ensure_ascii=False) + "\n")

    print(f"{len(alerts)} alerts ({duplicates} duplicate event_key) -> {out.relative_to(ROOT)}")
    for n, group in enumerate(clusters(alerts), start=1):
        rules = sorted({a["rule_id"] for a in group})
        print(f"\n[c{n:02d}] {iso(float(group[0]['_time']))} .. {iso(float(group[-1]['_time']))} "
              f"host={group[0].get('host')} alerts={len(group)} rules={rules}")
        seen = set()
        for alert in group:
            hint = f"{alert['rule_id']}: {feature(alert)}"
            if hint not in seen:
                seen.add(hint)
                print(f"   {hint}")
    return 0 if duplicates == 0 else 1


def _ssl_context():
    import ssl
    context = ssl.create_default_context(cafile=str(ROOT / ".local" / "splunk-mgmt.pem"))
    # Pinned leaf certificate without SAN, as in the triage service.
    context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    context.check_hostname = False
    return context


if __name__ == "__main__":
    sys.exit(main())

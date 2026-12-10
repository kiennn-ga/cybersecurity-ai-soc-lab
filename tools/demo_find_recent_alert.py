"""Week 11 video demo: find the newest PS-001 alerts in the lab Splunk, for a live run of
tools/run_week7_live_demo.py right after an attack script ran on WIN10.

Read-only, with the triage account and the pinned certificate (same as the live demo).
Prints only what is safe on screen: event_key, alert time, EventCode and the ready command.
No host name, user or command line is printed.

    python -B tools/demo_find_recent_alert.py               # last 15 minutes
    python -B tools/demo_find_recent_alert.py --minutes 60
"""

import argparse
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import httpx2  # noqa: E402
import run_week7_live_demo as live  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--minutes", type=int, default=15, help="look back this many minutes (1-1440)")
    args = parser.parse_args()
    if not 1 <= args.minutes <= 1440:
        print("--minutes must be 1-1440", file=sys.stderr)
        return 2

    env = {k: v for k, v in live.load_env(ROOT / ".env").items() if k.startswith(("SPLUNK_", "ENRICHMENT_", "TRIAGE_"))}
    cfg = live.EnrichmentConfig.from_env({**env, "ENRICHMENT_ENABLED": "true"})
    if not cfg.ca_file or not Path(cfg.ca_file).exists():
        print("SPLUNK_CA_FILE missing; run tools/week7_pin_splunk_cert.py", file=sys.stderr)
        return 1
    spl = live.PS001_SPL.read_text(encoding="utf-8").strip()
    now = time.time()
    try:
        rows = live.Reader(cfg).oneshot(f"search {spl} | table event_key soc_time_text EventCode",
                                        now - args.minutes * 60, now + 60)
    except httpx2.HTTPError as error:
        print(f"Splunk query failed: {type(error).__name__}", file=sys.stderr)
        return 1

    alerts = sorted(((float(r["soc_time_text"]), r["event_key"], r.get("EventCode", "?")) for r in rows
                     if live.re.fullmatch(r"v1:[0-9a-f]{64}", r.get("event_key", ""))), reverse=True)
    if not alerts:
        print(f"No PS-001 alert in the last {args.minutes} minutes. Wait a minute for the forwarder, then retry.")
        return 1
    print(f"PS-001 alerts in the last {args.minutes} minutes (newest first):")
    for epoch, key, code in alerts[:5]:
        print(f"  {datetime.fromtimestamp(epoch).strftime('%H:%M:%S')}  EventCode {code}  {key[:20]}...")
    epoch, key, _ = alerts[0]
    print("\nTriage the newest one:")
    print(f"python -B tools/run_week7_live_demo.py --alert {key} --around {epoch:.3f} --out-dir .local/demo-live")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

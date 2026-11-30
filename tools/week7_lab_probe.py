"""Week 7 day 1: read-only Splunk lab probe.

Checks that the lab has what week 7 enrichment needs:
  1. Splunk REST reachable, current user and roles;
  2. PowerShell 4104 and Sysmon 1 events exist;
  3. PS-001.spl, run ad hoc over history, yields at least one alert row;
  4. for each such alert, Sysmon events on the same host within +-N minutes
     (the context only REST can add);
  5. whether the read-only role/user for triage already exists.

Only GET requests and oneshot searches are sent. Nothing is created or changed.
The report keeps hostnames hashed and never stores CommandLine or script text.

Usage (from the repo root):
  python -B tools/week7_lab_probe.py --ca-file path/to/splunk-ca.pem
  python -B tools/week7_lab_probe.py --insecure-lab   # self-signed lab cert, recorded in the report
"""

import argparse
import base64
import hashlib
import json
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PS001_SPL = ROOT / "splunk-config" / "apps" / "soc_lab" / "searches" / "PS-001.spl"
DEFAULT_OUT = ROOT / "evaluation" / "week7_reports" / "day1_lab_probe.json"
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
ROLE_NAME = "soc_triage_ro"
USER_NAME = "soc_triage_reader"


def load_env(path: Path) -> dict[str, str]:
    env = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                env[key.strip()] = value.strip()
    return env


def host_tag(host: str) -> str:
    return "host-" + hashlib.sha256(host.lower().encode()).hexdigest()[:10]


class Splunk:
    def __init__(self, base: str, user: str, password: str, context: ssl.SSLContext, timeout: float):
        self.base = base.rstrip("/")
        token = base64.b64encode(f"{user}:{password}".encode()).decode()
        self.headers = {"Authorization": f"Basic {token}"}
        self.context = context
        self.timeout = timeout

    def request(self, path: str, data: dict | None = None) -> tuple[int, dict]:
        query = {"output_mode": "json"}
        url = f"{self.base}{path}"
        body = None
        if data is None:
            url += "?" + urllib.parse.urlencode(query)
        else:
            body = urllib.parse.urlencode({**query, **data}).encode()
        req = urllib.request.Request(url, data=body, headers=self.headers)
        try:
            with urllib.request.urlopen(req, context=self.context, timeout=self.timeout) as resp:
                return resp.status, json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as error:
            return error.code, {}

    def oneshot(self, spl: str, earliest: str = "0", latest: str = "now", count: int = 100) -> list[dict]:
        # oneshot is a read-only search job; POST is the API's required verb, not a write.
        status, payload = self.request(
            "/services/search/jobs",
            {"search": spl, "exec_mode": "oneshot", "earliest_time": earliest,
             "latest_time": latest, "count": str(count)},
        )
        if status != 200:
            raise RuntimeError(f"search failed with HTTP {status}")
        return payload.get("results", [])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    tls = parser.add_mutually_exclusive_group(required=True)
    tls.add_argument("--ca-file", help="CA bundle that signed the Splunk management certificate")
    tls.add_argument("--insecure-lab", action="store_true", help="skip TLS verification (recorded in the report)")
    parser.add_argument("--base-url", default=None, help="default https://127.0.0.1:<SPLUNK_MGMT_PORT>")
    parser.add_argument("--window-minutes", type=int, default=5)
    parser.add_argument("--max-alerts", type=int, default=5)
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args()

    env = load_env(ROOT / ".env")
    user = env.get("SPLUNK_USERNAME", "")
    password = env.get("SPLUNK_PASSWORD", "")
    if not user or not password or password == "changeme":
        print("SPLUNK_USERNAME/SPLUNK_PASSWORD are missing in .env", file=sys.stderr)
        return 2
    base = args.base_url or f"https://127.0.0.1:{env.get('SPLUNK_MGMT_PORT', '8089')}"

    if args.insecure_lab:
        context = ssl._create_unverified_context()  # explicit lab-only choice, reported below
    else:
        context = ssl.create_default_context(cafile=args.ca_file)
    splunk = Splunk(base, user, password, context, args.timeout)
    idx_ps = env.get("SPLUNK_INDEX_POWERSHELL", "windows_powershell")
    idx_sysmon = env.get("SPLUNK_INDEX_SYSMON", "windows_sysmon")
    idx_ext = env.get("SPLUNK_INDEX_EXTERNAL_VALIDATION", "external_validation")

    report: dict = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "tls_verified": not args.insecure_lab,
        "window_minutes": args.window_minutes,
    }

    try:
        status, info = splunk.request("/services/server/info")
    except (urllib.error.URLError, OSError) as error:
        print(f"Cannot reach Splunk REST at {base}: {error}", file=sys.stderr)
        return 1
    if status != 200:
        print(f"Splunk REST returned HTTP {status} (check credentials)", file=sys.stderr)
        return 1
    content = info["entry"][0]["content"]
    report["server"] = {key: content.get(key) for key in ("version", "product_type", "isFree", "isTrial")}

    _, ctx = splunk.request("/services/authentication/current-context")
    ctx_content = ctx.get("entry", [{}])[0].get("content", {})
    report["current_user"] = {"username": ctx_content.get("username"), "roles": ctx_content.get("roles")}

    report["readonly_role_exists"] = splunk.request(f"/services/authorization/roles/{ROLE_NAME}")[0] == 200
    report["readonly_user_exists"] = splunk.request(f"/services/authentication/users/{USER_NAME}")[0] == 200

    counts = {}
    for label, spl in {
        "powershell_4104": f"search index={idx_ps} EventCode=4104",
        "sysmon_1": f"search index={idx_sysmon} EventCode=1",
        "external_validation": f"search index={idx_ext}",
    }.items():
        rows = splunk.oneshot(spl + " | stats count min(_time) as first max(_time) as last dc(host) as hosts")
        row = rows[0] if rows else {}
        counts[label] = {
            "count": int(row.get("count", 0)),
            "hosts": int(row.get("hosts", 0)),
            "first": row.get("first"),
            "last": row.get("last"),
        }
    report["event_counts"] = counts

    ps001 = PS001_SPL.read_text(encoding="utf-8").strip()
    alert_rows = splunk.oneshot(
        "search " + ps001
        + " | where normalization_status=\"candidate\""
        + " | sort - soc_time_text"
        + f" | head {args.max_alerts}"
        + " | table soc_time_text host EventCode event_key normalization_status"
    )

    alerts = []
    for row in alert_rows:
        host = row.get("host", "")
        entry = {
            "host_tag": host_tag(host) if host else None,
            "time": row.get("soc_time_text"),
            "event_code": row.get("EventCode"),
            "event_key": row.get("event_key"),
        }
        try:
            t = float(row.get("soc_time_text", ""))
        except ValueError:
            entry["context"] = "invalid_time"
            alerts.append(entry)
            continue
        if not HOST_RE.fullmatch(host):
            entry["context"] = "invalid_host"
            alerts.append(entry)
            continue
        span = args.window_minutes * 60
        ctx_rows = splunk.oneshot(
            f'search index={idx_sysmon} host="{host}" | stats count by EventCode',
            earliest=f"{t - span:.3f}", latest=f"{t + span:.3f}",
        )
        entry["sysmon_context_by_event_code"] = {r["EventCode"]: int(r["count"]) for r in ctx_rows}
        alerts.append(entry)
    report["ps001_alerts"] = alerts

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, ensure_ascii=False))
    print(f"\nSaved: {args.out.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

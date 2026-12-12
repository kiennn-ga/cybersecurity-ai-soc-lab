"""Week 11 real-time demo: switch lab Splunk saved searches of app soc_lab into demo mode
(every minute, webhook to tools/demo_realtime_receiver.py) and back.

    python -B tools/demo_realtime_splunk.py status  --rules all
    python -B tools/demo_realtime_splunk.py enable                      # PS-001 only (default)
    python -B tools/demo_realtime_splunk.py enable  --rules PS-001,CD-001
    python -B tools/demo_realtime_splunk.py disable --rules all         # after the recording

--rules takes PS-001, BF-001, CD-001, PERSIST-REVIEW (comma-separated) or "all". Switch on
only the rules of the attack you are about to run: PERSIST-REVIEW also fires on ordinary
Windows and software activity, and each alert is one LLM call.

A Splunk admin account is asked at the prompt; it is never stored or printed. TLS uses the
pinned certificate from .env (SPLUNK_CA_FILE), the same as the triage service.

Only the named saved searches are changed. Splunk writes the change to
soc_lab/local/savedsearches.conf; the committed default file is not touched. "disable"
writes back the values of splunk-config/apps/soc_lab/default/savedsearches.conf (disabled,
not scheduled, webhook off), so the searches are off again after the recording.

Demo mode differs from the committed draft in four ways, all for the recording:
  * enabled and scheduled every minute (BF-001's draft runs every 5 minutes);
  * window -5m..now instead of -7m@m..-2m@m, so an alert shows up about a minute after
    the event instead of two to three minutes;
  * one webhook per event_key for 15 minutes (alert.suppress on event_key), because the
    windows of successive runs overlap;
  * webhook on, to the demo receiver.
BF-001 counts failed logons in 5-minute bins; in demo mode the first webhook of a bin can
come before the bin is complete, so its count may be lower than the final one.
This is a demo switch, not the acceptance of the scheduled path (still open, see
docs/limitations.md).
"""

import argparse
import getpass
import re
import sys
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ai-service"))
sys.path.insert(0, str(ROOT / "tools"))

import httpx2  # noqa: E402
from splunk_context import EnrichmentConfig  # noqa: E402
from week7_lab_probe import load_env  # noqa: E402

RULES = ("PS-001", "BF-001", "CD-001", "PERSIST-REVIEW")
DEFAULT_CONF = ROOT / "splunk-config" / "apps" / "soc_lab" / "default" / "savedsearches.conf"
DEFAULT_URL = "http://host.docker.internal:8766/webhook"
URL_RE = re.compile(r"https?://[A-Za-z0-9.-]+:[0-9]{2,5}/webhook")
SHOWN = ("disabled", "is_scheduled", "cron_schedule", "dispatch.earliest_time", "dispatch.latest_time",
         "alert.suppress", "alert.suppress.period", "actions", "action.webhook", "action.webhook.param.url")
# conf key -> REST argument, where they differ
REST_NAME = {"enableSched": "is_scheduled"}
DRAFT_KEYS = ("disabled", "enableSched", "cron_schedule", "dispatch.earliest_time", "dispatch.latest_time",
              "alert.digest_mode", "alert.suppress", "alert.suppress.fields", "alert.suppress.period",
              "action.webhook", "action.webhook.param.url")


def search_name(rule: str) -> str:
    return f"SOC Lab - {rule}"


def parse_rules(text: str) -> list[str]:
    """'all' or a comma-separated list of known rule ids; order kept, duplicates dropped."""
    if text.strip().lower() == "all":
        return list(RULES)
    rules = []
    for part in text.split(","):
        rule = part.strip().upper()
        if rule not in RULES:
            raise ValueError(f"unknown rule {part.strip()!r}; use {', '.join(RULES)} or all")
        if rule not in rules:
            rules.append(rule)
    if not rules:
        raise ValueError("no rule given")
    return rules


def draft_values(conf_text: str, rule: str = "PS-001") -> dict[str, str]:
    """The committed values of one rule's stanza (only the keys demo mode changes)."""
    header = f"[{search_name(rule)}]"
    if header not in conf_text:
        raise ValueError(f"default conf lacks {header}")
    stanza = conf_text.split(header, 1)[1].split("\n[", 1)[0]
    values = {}
    for line in stanza.splitlines():
        match = re.match(r"([A-Za-z0-9_.]+)\s*=\s*(.*)$", line)
        if match and match.group(1) in DRAFT_KEYS:
            values[REST_NAME.get(match.group(1), match.group(1))] = match.group(2).strip()
    missing = {REST_NAME.get(k, k) for k in DRAFT_KEYS} - set(values)
    if missing:
        raise ValueError(f"{header} lacks {sorted(missing)}")
    values["actions"] = "webhook" if values["action.webhook"] == "1" else ""
    return values


def demo_values(url: str) -> dict[str, str]:
    return {"disabled": "0", "is_scheduled": "1", "cron_schedule": "* * * * *",
            "dispatch.earliest_time": "-5m", "dispatch.latest_time": "now",
            "alert.digest_mode": "0", "alert.suppress": "1", "alert.suppress.fields": "event_key",
            "alert.suppress.period": "15m", "actions": "webhook", "action.webhook": "1",
            "action.webhook.param.url": url}


def main_cli() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=("status", "enable", "disable"))
    parser.add_argument("--rules", default="PS-001", help=f"comma-separated {', '.join(RULES)}, or all (default PS-001)")
    parser.add_argument("--user", default="admin", help="Splunk admin user (password is asked)")
    parser.add_argument("--url", default=DEFAULT_URL, help=f"receiver URL seen from the Splunk container ({DEFAULT_URL})")
    args = parser.parse_args()
    try:
        rules = parse_rules(args.rules)
    except ValueError as error:
        print(f"--rules: {error}", file=sys.stderr)
        return 2
    if not URL_RE.fullmatch(args.url):
        print("--url must look like http://host:port/webhook", file=sys.stderr)
        return 2

    env = {k: v for k, v in load_env(ROOT / ".env").items() if k.startswith("SPLUNK_")}
    cfg = EnrichmentConfig.from_env({**env, "ENRICHMENT_ENABLED": "true"})
    if not cfg.ca_file or not Path(cfg.ca_file).exists():
        print("SPLUNK_CA_FILE missing; run tools/week7_pin_splunk_cert.py", file=sys.stderr)
        return 1
    conf_text = DEFAULT_CONF.read_text(encoding="utf-8")
    try:
        updates = {rule: demo_values(args.url) if args.action == "enable" else draft_values(conf_text, rule)
                   for rule in rules} if args.action != "status" else {}
    except ValueError as error:
        print(f"Default conf: {error}", file=sys.stderr)
        return 1
    password = getpass.getpass(f"Splunk password for {args.user}: ")
    auth = (args.user, password)

    failed = False
    try:
        with httpx2.Client(verify=cfg.ssl_context(), timeout=30) as client:
            for rule in rules:
                entity = (f"{cfg.base_url}/servicesNS/nobody/soc_lab/saved/searches/"
                          f"{quote(search_name(rule), safe='')}")
                if rule in updates:
                    response = client.post(entity, data={**updates[rule], "output_mode": "json"}, auth=auth)
                    if response.status_code != 200:
                        print(f"{search_name(rule)}: update failed, HTTP {response.status_code}", file=sys.stderr)
                        failed = True
                        continue
                response = client.get(entity, params={"output_mode": "json"}, auth=auth)
                if response.status_code != 200:
                    print(f"{search_name(rule)}: read failed, HTTP {response.status_code}", file=sys.stderr)
                    failed = True
                    continue
                content = response.json()["entry"][0]["content"]
                print(f"{search_name(rule)} ({args.action}):")
                for key in SHOWN:
                    print(f"  {key} = {content.get(key, '')}")
            hook = client.get(f"{cfg.base_url}/servicesNS/nobody/system/configs/conf-alert_actions/webhook",
                              params={"output_mode": "json"}, auth=auth)
    except (httpx2.HTTPError, ValueError, KeyError, IndexError) as error:
        print(f"Splunk request failed: {type(error).__name__}", file=sys.stderr)
        return 1

    if hook.status_code == 200:
        hook_conf = hook.json()["entry"][0]["content"]
        print(f"[webhook] enable_allowlist = {hook_conf.get('enable_allowlist', '(not set)')}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main_cli())

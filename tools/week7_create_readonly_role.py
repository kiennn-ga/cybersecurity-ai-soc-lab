"""Week 7 day 1: create the read-only Splunk role and user for triage enrichment.

Default is a dry run that prints what would be created. With --apply it uses the
admin credentials in .env (SPLUNK_USERNAME/SPLUNK_PASSWORD) to create:

  role soc_triage_ro      capability "search" only, no inherited roles, Splunk default
                          capabilities (run_collect, ...) disabled, 30 s / 1 h search limits,
                          indexes limited to ENRICHMENT_INDEXES, small job quota;
  user soc_triage_reader  role soc_triage_ro only.

The user's password is generated locally and written to .env as
SPLUNK_TRIAGE_PASSWORD. It is never printed. An existing role is re-hardened
and its index list reset to ENRICHMENT_INDEXES (idempotent; week 8 adds windows_security);
an existing user and its password are left unchanged.

Usage (from the repo root):
  python -B tools/week7_create_readonly_role.py --insecure-lab            # dry run
  python -B tools/week7_create_readonly_role.py --insecure-lab --apply
Undo (Splunk Web > Settings > Users / Roles, or REST DELETE on the same endpoints).
"""

import argparse
import base64
import json
import re
import secrets
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENV_PATH = ROOT / ".env"
ROLE = "soc_triage_ro"
USER = "soc_triage_reader"
INDEX_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,79}$")
# Default capabilities Splunk adds to every role. run_collect/run_mcollect can write
# events into an index through `| collect`, so a read-only role must not keep them.
HARDENING = [
    ("run_collect", "disabled"),
    ("run_mcollect", "disabled"),
    ("edit_own_objects", "disabled"),
    ("list_all_objects", "disabled"),
    ("schedule_rtsearch", "disabled"),
    ("srchMaxTime", "30"),
    ("srchTimeWin", "3600"),
]


def load_env() -> dict[str, str]:
    env = {}
    for line in ENV_PATH.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            env[key.strip()] = value.strip()
    return env


def set_env_value(key: str, value: str) -> None:
    lines = ENV_PATH.read_text(encoding="utf-8").splitlines()
    for i, line in enumerate(lines):
        if line.split("=", 1)[0].strip() == key:
            lines[i] = f"{key}={value}"
            break
    else:
        lines.append(f"{key}={value}")
    ENV_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")


def call(base, headers, context, method, path, fields=None):
    body = urllib.parse.urlencode(fields or [], doseq=True).encode() if fields is not None else None
    url = f"{base}{path}?output_mode=json"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, context=context, timeout=30) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode(errors="replace")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    tls = parser.add_mutually_exclusive_group(required=True)
    tls.add_argument("--ca-file")
    tls.add_argument("--insecure-lab", action="store_true")
    parser.add_argument("--pinned-cert", action="store_true",
                        help="with --ca-file: trust that exact certificate (like the triage service) and skip "
                             "the hostname check; Splunk's default certificate has no SAN for 127.0.0.1")
    parser.add_argument("--apply", action="store_true", help="actually create the role and user")
    args = parser.parse_args()

    env = load_env()
    indexes = [i.strip() for i in env.get(
        "ENRICHMENT_INDEXES", "windows_sysmon,windows_powershell,external_validation").split(",") if i.strip()]
    bad = [i for i in indexes if not INDEX_RE.fullmatch(i)]
    if bad:
        print(f"Invalid index names in ENRICHMENT_INDEXES: {bad}", file=sys.stderr)
        return 2

    role_fields = [
        ("name", ROLE),
        ("capabilities", "search"),
        ("srchJobsQuota", "3"),
        ("rtSrchJobsQuota", "0"),
        ("srchDiskQuota", "50"),
    ] + [("srchIndexesAllowed", i) for i in indexes] + [("srchIndexesDefault", i) for i in indexes]

    print(f"Role {ROLE}: capability=search, imported_roles=none, indexes={indexes}, jobs=3, realtime=0, disk=50MB")
    print(f"User {USER}: roles=[{ROLE}], password generated locally -> .env SPLUNK_TRIAGE_PASSWORD")
    if not args.apply:
        print("\nDry run only. Re-run with --apply to create them.")
        return 0

    admin, password = env.get("SPLUNK_USERNAME", ""), env.get("SPLUNK_PASSWORD", "")
    if not admin or not password or password == "changeme":
        print("Admin SPLUNK_USERNAME/SPLUNK_PASSWORD are missing in .env", file=sys.stderr)
        return 2
    base = f"https://127.0.0.1:{env.get('SPLUNK_MGMT_PORT', '8089')}"
    if args.insecure_lab:
        context = ssl._create_unverified_context()
    else:
        context = ssl.create_default_context(cafile=args.ca_file)
        if args.pinned_cert:
            # Same verification as splunk_context.EnrichmentConfig.ssl_context().
            context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
            context.check_hostname = False
    headers = {"Authorization": "Basic " + base64.b64encode(f"{admin}:{password}".encode()).decode()}

    if call(base, headers, context, "GET", f"/services/authorization/roles/{ROLE}")[0] == 200:
        print(f"Role {ROLE} already exists.")
    else:
        status, text = call(base, headers, context, "POST", "/services/authorization/roles", role_fields)
        if status not in (200, 201):
            print(f"Creating role failed: HTTP {status}\n{text[:500]}", file=sys.stderr)
            return 1
        print(f"Role {ROLE} created.")

    # Splunk grants some capabilities to every new role by default; switch them off
    # explicitly and cap search runtime/time range. Idempotent. Two writes are needed:
    # 1. the roles handler resets capabilities and srchTimeWin and applies them at once;
    # 2. the conf endpoint persists the same values plus srchMaxTime, which the roles
    #    handler rejects. srchMaxTime takes effect only after a Splunk restart.
    # The role lives in etc/system/local, which outranks apps/*/local for authorize.conf,
    # so the conf write must target the system namespace, not the admin's default app.
    # Week 8: the index list is re-applied too, so an existing role follows
    # ENRICHMENT_INDEXES (windows_security for PERSIST-REVIEW and BF-001 context).
    status, text = call(base, headers, context, "POST", f"/services/authorization/roles/{ROLE}",
                        [("capabilities", "search"), ("srchTimeWin", dict(HARDENING)["srchTimeWin"])]
                        + [("srchIndexesAllowed", i) for i in indexes]
                        + [("srchIndexesDefault", i) for i in indexes])
    if status == 200:
        status, text = call(base, headers, context, "POST",
                            f"/servicesNS/nobody/system/configs/conf-authorize/role_{ROLE}", HARDENING)
    if status not in (200, 201):
        print(f"Hardening role failed: HTTP {status}\n{text[:500]}", file=sys.stderr)
        return 1
    print(f"Role {ROLE} hardened: capabilities=search only "
          f"({', '.join(k for k, v in HARDENING if v == 'disabled')} disabled); "
          f"srchTimeWin={dict(HARDENING)['srchTimeWin']}s; "
          f"srchMaxTime={dict(HARDENING)['srchMaxTime']}s after next Splunk restart.")

    if call(base, headers, context, "GET", f"/services/authentication/users/{USER}")[0] == 200:
        print(f"User {USER} already exists; left unchanged (password in .env not touched).")
        print_effective(base, headers, context)
        return 0
    user_password = secrets.token_urlsafe(24)
    status, text = call(base, headers, context, "POST", "/services/authentication/users",
                        [("name", USER), ("password", user_password), ("roles", ROLE)])
    if status not in (200, 201):
        # Splunk error text does not echo the password field.
        print(f"Creating user failed: HTTP {status}\n{text[:500]}", file=sys.stderr)
        return 1
    set_env_value("SPLUNK_TRIAGE_USERNAME", USER)
    set_env_value("SPLUNK_TRIAGE_PASSWORD", user_password)
    print(f"User {USER} created. Password saved to .env (not printed).")
    print_effective(base, headers, context)
    return 0


def print_effective(base, headers, context) -> None:
    _, text = call(base, headers, context, "GET", f"/services/authorization/roles/{ROLE}")
    content = json.loads(text)["entry"][0]["content"]
    print("Effective role:", json.dumps({k: content.get(k) for k in (
        "capabilities", "imported_roles", "srchIndexesAllowed", "srchJobsQuota", "rtSrchJobsQuota",
        "srchMaxTime", "srchTimeWin")}))


if __name__ == "__main__":
    sys.exit(main())

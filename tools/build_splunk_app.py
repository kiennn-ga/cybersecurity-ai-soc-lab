"""Build the disabled soc_lab draft locally; never connect to Splunk."""
import argparse
import csv
import hashlib
import io
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
APP = Path("splunk-config/apps/soc_lab")
ENDPOINT = "http://soc-lab-receiver.invalid:8765/webhook"
ADAPTER_VERSION = "0.1.1-draft"
APP_VERSION = "0.1.2"
CONFIG_VERSION = "0.1.2-draft"
TECHNIQUES = {"PS-001": "T1059.001;T1105", "BF-001": "T1110.001",
              "CD-001": "T1003;T1003.001", "PERSIST-REVIEW": "T1053.005;T1547.001"}
COMMON = "_time host User Image CommandLine ParentImage ParentCommandLine EventCode rule_id technique tier verdict schema_version event_key"
# Provenance nay duoc giu trong result de doi chieu key truoc khi bat action.
PROVENANCE = "soc_host_norm soc_channel soc_record_id source sourcetype soc_raw_sha256 soc_time_text key_material key_method normalization_status"
EXTRA = {
    "PS-001": "ProcessGuid ScriptBlockId",
    "BF-001": "domain src_ip failed_events first_seen last_seen bucket_start logon_types authentication_packages detection",
    "CD-001": "TargetImage GrantedAccess SourceImage CallTrace SourceProcessGUID SourceProcessGuid ProcessGuid candidate_alert signal priority",
    "PERSIST-REVIEW": "TaskName TaskContent TargetObject Details activity_type priority detection",
}


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def snapshot_errors(root):
    errors = []
    for line in (root / "splunk-config/rules-v2.sha256").read_text(encoding="utf-8").splitlines():
        expected, relative = line.split(None, 1)
        path = root / relative
        if not path.is_file() or sha256(path.read_bytes()) != expected:
            errors.append("week4_checksum_mismatch:" + relative)
    return errors


def scope(root):
    with (root / "evaluation/week5_rule_scope.csv").open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    core = [row for row in rows if row["in_initial_scope"] == "true"]
    if {row["rule_id"] for row in core} != set(TECHNIQUES) or len(core) != 4:
        raise ValueError("scope must contain exactly the four approved core rules")
    if any(row["initial_enabled"] != "false" or row["app_name"] != "soc_lab" for row in rows):
        raise ValueError("initial app scope must remain disabled")
    with (root / "splunk-config/rules-v2.csv").open(encoding="utf-8", newline="") as stream:
        snapshot = {row["rule_id"]: row for row in csv.DictReader(stream)}
    tiers = {"PS-001": "alert", "BF-001": "alert", "CD-001": "priority", "PERSIST-REVIEW": "review"}
    for row in core:
        original = snapshot[row["rule_id"]]
        if (row["source_query"] != original["spl_file"] or row["role"] != original["role"]
                or row["tier"] != tiers[row["rule_id"]] or row["verdict"] != "needs_context"
                or row["saved_search_name"] != "SOC Lab - " + row["rule_id"]
                or row["detection_version"] != "week4-v2" or row["payload_schema_version"] != "1.0"):
            raise ValueError("scope contract mismatch: " + row["rule_id"])
    return core


def nonempty(field):
    # Chi thay null/chuoi rong; khong trim noi dung command cua event goc.
    return f'{field}=if(isnull({field}) OR len(trim({field}))=0,"N/A",{field})'


def key_string_array(*fields):
    # tostring/replace can retain numeric field typing at runtime. Disable JSON
    # type inference explicitly: every key component must be a JSON string.
    return 'mv_to_json_array(mvappend(' + ','.join(fields) + '),false())'


def adapted_search(root, row):
    rule = row["rule_id"]
    lines = (root / row["source_query"]).read_text(encoding="utf-8").splitlines()
    tables = [line for line in lines if line.startswith("| table ")]
    if len(tables) != 1:
        raise ValueError("expected exactly one presentation table: " + rule)
    # Giu nguyen where/stats/dedup/sort va thu tu. Bo table cu de khong mat
    # _raw/channel/record ID va context; chi them adapter sau selection goc.
    core = "\n".join(line for line in lines if not line.startswith("| table "))
    adapter = [
        f'| eval rule_id="{rule}", technique="{TECHNIQUES[rule]}", tier="{row["tier"]}", verdict="needs_context", schema_version="1.0", adapter_version="{ADAPTER_VERSION}"',
        '| eval soc_host_norm=lower(trim(host)), soc_time_text=tostring(_time)',
        # Cat zero cuoi phan le, khong dung printf/round de lam tron event time.
        r'| eval soc_time_text=replace(replace(soc_time_text,"([.][0-9]*?)0+$","\\1"),"[.]$","")',
    ]
    if rule == "BF-001":
        adapter += [
            '| eval bucket_start=soc_time_text, first_seen=tostring(first_seen), last_seen=tostring(last_seen), failed_events=tostring(failed_events)',
            '| eval logon_types=coalesce(mv_to_json_array(logon_types,true()),"[]"), authentication_packages=coalesce(mv_to_json_array(authentication_packages,false()),"[]")',
            '| eval key_method="bucket", key_material=' + key_string_array('"v1"','rule_id','soc_host_norm','src_ip','domain','User','soc_time_text'),
        ]
    else:
        adapter += [
            '| eval soc_channel=lower(trim(coalesce(nullif(Channel,""),nullif(ChannelName,"")))), soc_record_id=tostring(coalesce(EventRecordID,RecordNumber)), soc_raw_sha256=sha256(_raw)',
            '| eval soc_record_id=replace(soc_record_id,"^0+(?=[0-9])","")',
            '| eval key_method=case(isnotnull(soc_channel) AND len(soc_channel)>0 AND match(soc_record_id,"^[0-9]+$"),"record_id",isnotnull(source) AND len(trim(source))>0 AND isnotnull(sourcetype) AND len(trim(sourcetype))>0 AND isnotnull(soc_raw_sha256),"raw_sha256",true(),"missing")',
            '| eval key_material=case(key_method="record_id",' + key_string_array('"v1"','rule_id','soc_host_norm','soc_channel','tostring(EventCode)','soc_time_text','"record_id"','soc_record_id') + ',key_method="raw_sha256",' + key_string_array('"v1"','rule_id','soc_host_norm','source','sourcetype','tostring(EventCode)','soc_time_text','"raw_sha256"','soc_raw_sha256') + ')',
        ]
    adapter += [
        '| eval normalization_status=if(isnotnull(soc_host_norm) AND len(soc_host_norm)>0 AND soc_host_norm!="n/a" AND match(soc_time_text,"^[0-9]+([.][0-9]+)?$") AND isnotnull(key_material),"candidate","missing_identity_or_time")',
        '| eval event_key=if(normalization_status="candidate","v1:".sha256(key_material),"N/A")',
    ]
    required = "host User Image CommandLine ParentImage ParentCommandLine".split()
    if rule == "CD-001":
        required += "TargetImage GrantedAccess".split()
    elif rule == "PERSIST-REVIEW":
        required += "TaskName TaskContent TargetObject Details".split()
    adapter.append("| eval " + ", ".join(nonempty(field) for field in required))
    # De nguyen row khong tao duoc identity de QA thay loi; khong where loc mat.
    adapter += ['| eval _time=soc_time_text, EventCode=tostring(EventCode)',
                "| table " + COMMON + " adapter_version " + EXTRA[rule] + " " + PROVENANCE]
    return core + "\n" + "\n".join(adapter) + "\n"


def search_settings(row, search):
    bf = row["rule_id"] == "BF-001"
    return {
        "description": f'{row["rule_id"]} {row["role"]}; draft only; needs_context; NOT ACCEPTED',
        "disabled": "1", "enableSched": "0", "is_visible": "1",
        "cron_schedule": "2-59/5 * * * *" if bf else "* * * * *",
        "dispatch.earliest_time": "-7m@m", "dispatch.latest_time": "-2m@m",
        "max_concurrent": "1", "realtime_schedule": "1", "schedule_window": "0",
        "allow_skew": "0", "run_on_startup": "0",
        "counttype": "number of events", "relation": "greater than", "quantity": "0",
        "alert.digest_mode": "0", "alert.track": "1",
        "alert.suppress": "0", "alert.suppress.fields": "event_key", "alert.suppress.period": "10m",
        # Bat/tat action bang action.<name>; "actions" khong phai key .conf
        # hop le theo btool cua Splunk 10.6.0.5 (du co the xuat hien tren REST).
        "action.webhook": "0", "action.webhook.param.url": ENDPOINT,
        "search": search.rstrip("\n"),
    }


def stanza(name, settings):
    lines = ["[" + name + "]"]
    for key, value in settings.items():
        parts = value.split("\n")
        for index, part in enumerate(parts):
            prefix = key + " = " if index == 0 else ""
            suffix = " \\" if index < len(parts) - 1 else ""
            lines.append(prefix + part + suffix)
    return "\n".join(lines) + "\n"


def expected_files(root):
    errors = snapshot_errors(root)
    if errors:
        raise ValueError("; ".join(errors))
    files, manifests, stanzas = {}, [], []
    for row in scope(root):
        search = adapted_search(root, row)
        body = stanza(row["saved_search_name"], search_settings(row, search))
        stanzas.append(body)
        relative = "searches/" + row["rule_id"] + ".spl"
        files[relative] = search
        manifests.append({
            "rule_id": row["rule_id"], "saved_search_name": row["saved_search_name"],
            "role": row["role"], "enabled": "false", "source_query": row["source_query"],
            "source_sha256": sha256((root / row["source_query"]).read_bytes()),
            "detection_version": row["detection_version"], "adapter_version": ADAPTER_VERSION,
            "config_version": CONFIG_VERSION,
            "payload_schema_version": "1.0", "app_query": relative,
            "query_sha256": sha256(search.encode()), "config_hash": sha256(body.encode()),
            "status": "Chưa kiểm thử", "config_hash_scope": "UTF-8 LF stanza; includes search and operational settings; excludes local overrides and ACL",
        })
    files["default/savedsearches.conf"] = (
        "# Generated by tools/build_splunk_app.py; do not edit generated defaults.\n"
        f"# Operational config {CONFIG_VERSION}; action.<name> flags only.\n"
        "# Draft: disabled=1, enableSched=0, action.webhook=0. No live acceptance.\n"
        "# Schedule/grace/suppression are trial values, not measured guarantees.\n\n" + "\n".join(stanzas))
    files["default/app.conf"] = f"""# App enabled does not enable its saved searches.
[install]
is_configured = 1
state = enabled

[ui]
is_visible = 0
label = SOC Lab

[launcher]
author = soc-lab
description = Four core lab searches; disabled draft pending acceptance
version = {APP_VERSION}
"""
    files["metadata/default.meta"] = """# Restrict the draft to the existing admin role; do not create new roles.
[]
access = read : [ admin ], write : [ admin ]
export = none

[savedsearches]
access = read : [ admin ], write : [ admin ]
export = none
owner = nobody
"""
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=list(manifests[0]), lineterminator="\n")
    writer.writeheader()
    writer.writerows(manifests)
    files["rule-manifest.csv"] = buffer.getvalue()
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args()
    files = expected_files(args.root)
    for relative, content in files.items():
        target = args.root / APP / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8", newline="\n")
    print(f"Generated {len(files)} files under {APP}; no installation or enablement")


if __name__ == "__main__":
    main()

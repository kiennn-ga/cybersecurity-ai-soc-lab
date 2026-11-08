"""Prepare one pinned OTRF pilot as data only; never executes dataset commands."""
import argparse
from collections import Counter
import csv
import datetime as dt
import hashlib
import json
from pathlib import Path, PurePosixPath
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parents[1]
DATASET = "SDWIN-190518202151"
REVISION = "d9d40ef123d2c87d5d3df28c96bcab4f0faccc87"
REPOSITORY = "https://raw.githubusercontent.com/OTRF/Security-Datasets/" + REVISION + "/"
SOURCE_PATH = "datasets/atomic/windows/credential_access/host/empire_mimikatz_logonpasswords.zip"
ARCHIVE_SHA256 = "bb4c057b62d781be5426e011872ba1a15070c07afbb24848a14458f4b22b06fb"
DOC_URL = "https://securitydatasets.com/notebooks/atomic/windows/credential_access/SDWIN-190518202151.html"
CACHE = ROOT / "evaluation/cache/otrf-SDWIN-190518202151"
MAX_EXPANDED = 128 * 1024 * 1024
MAX_LINE = 8 * 1024 * 1024
FIELDS = ("Image", "CommandLine", "ParentImage", "ParentCommandLine", "User", "SourceUser",
          "TargetUser", "SourceImage", "TargetImage", "GrantedAccess", "CallTrace", "ProcessGuid",
          "ParentProcessGuid", "SourceProcessGUID", "SourceProcessGuid", "TargetProcessGUID",
          "TargetProcessGuid", "ProcessId", "SourceProcessId", "TargetProcessId", "UtcTime")


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def verify_rule_snapshot():
    paths = []
    for line in (ROOT / "splunk-config/rules-v2.sha256").read_text(encoding="utf-8").splitlines():
        expected, relative = line.split("  ", 1)
        path = (ROOT / relative).resolve()
        if not path.is_relative_to(ROOT) or sha256(path) != expected:
            raise ValueError("Frozen rule snapshot mismatch: " + relative)
        paths.append(relative)
    return {"catalog_sha256": sha256(ROOT / "splunk-config/rules-v2.csv"),
            "snapshot_sha256": sha256(ROOT / "splunk-config/rules-v2.sha256"), "verified_files": len(paths)}


def download(relative, destination, maximum):
    if destination.exists():
        return
    request = urllib.request.Request(REPOSITORY + relative, headers={"User-Agent": "soc-lab-format-pilot"})
    with urllib.request.urlopen(request, timeout=30) as response, destination.open("xb") as output:
        if not response.url.startswith(REPOSITORY):
            raise ValueError("Unexpected download redirect.")
        total = 0
        while block := response.read(65536):
            total += len(block)
            if total > maximum:
                raise ValueError("Download exceeds pinned pilot size bound.")
            output.write(block)


def event_epoch(event):
    for name in ("UtcTime", "@timestamp", "EventTime"):
        value = event.get(name)
        if not isinstance(value, str) or not value.strip():
            continue
        try:
            parsed = dt.datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                if name != "UtcTime":
                    continue  # Do not silently assume the timezone of a collector timestamp.
                parsed = parsed.replace(tzinfo=dt.timezone.utc)
            return parsed.timestamp(), name
        except ValueError:
            continue
    return None, None


def adapt_event(event, source_line, archive_hash):
    if not isinstance(event, dict):
        raise ValueError("Expected one JSON object per line.")
    normalized = {key: event[key] for key in FIELDS
                  if key in event and (event[key] is None or isinstance(event[key], (str, int, float, bool)))}
    identifier = event.get("EventID")
    if isinstance(identifier, bool):
        identifier = None
    try:
        identifier = int(identifier) if identifier is not None else None
    except (ValueError, TypeError):
        identifier = None
    epoch, timestamp_field = event_epoch(event)
    normalized.update(EventCode=identifier, event_epoch=epoch,
                      dataset_host=event.get("Hostname") if isinstance(event.get("Hostname"), str) else None,
                      dataset_channel=event.get("Channel"), dataset_provider=event.get("SourceName"),
                      source_line=source_line, source_archive_sha256=archive_hash,
                      timestamp_source_field=timestamp_field)
    # NXLog AccountName/UserID describe event context, not necessarily SourceUser.
    for source, destination in (("AccountName", "event_account_name"), ("UserID", "event_user_sid"),
                                ("Domain", "event_domain")):
        if isinstance(event.get(source), (str, int)):
            normalized[destination] = event[source]
    if isinstance(normalized.get("GrantedAccess"), int) and not isinstance(normalized["GrantedAccess"], bool):
        normalized["GrantedAccess"] = hex(normalized["GrantedAccess"])
    return normalized


def prepare_archive(archive, destination):
    digest = sha256(archive)
    if digest != ARCHIVE_SHA256:
        raise ValueError("Archive SHA256 mismatch; do not inspect or ingest different bytes.")
    destination.mkdir(parents=True, exist_ok=True)
    raw_path = destination / "source.jsonl"
    normalized_path = destination / "otrf_SDWIN-190518202151_normalized.jsonl"
    channels, providers, identifiers, timestamp_sources, missing = (Counter() for _ in range(5))
    relevant, hosts = Counter(), set()
    source_hash = hashlib.sha256()
    records = total_bytes = max_source_line = max_output_line = 0
    first_epoch = last_epoch = None
    with zipfile.ZipFile(archive) as zipped:
        members = [item for item in zipped.infolist() if not item.is_dir()]
        if len(members) != 1:
            raise ValueError("Expected one JSON member, not a bundle of executables or scripts.")
        member = members[0]
        name = PurePosixPath(member.filename)
        if name.is_absolute() or ".." in name.parts or name.suffix.lower() != ".json" or member.file_size > MAX_EXPANDED:
            raise ValueError("Unexpected ZIP member or expanded size.")
        with zipped.open(member) as source, raw_path.open("wb") as raw, normalized_path.open("wb") as output:
            line_number = 0
            while line := source.readline(MAX_LINE + 1):
                line_number += 1
                if len(line) > MAX_LINE:
                    raise ValueError("JSON line exceeds bounded pilot parser size.")
                total_bytes += len(line)
                if total_bytes > MAX_EXPANDED:
                    raise ValueError("Expanded stream exceeds bound.")
                raw.write(line)
                source_hash.update(line)
                max_source_line = max(max_source_line, len(line))
                if not line.strip():
                    continue
                event = json.loads(line.decode("utf-8-sig"))
                adapted = adapt_event(event, line_number, digest)
                encoded = (json.dumps(adapted, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
                output.write(encoded)
                records += 1
                max_output_line = max(max_output_line, len(encoded))
                channels[str(adapted["dataset_channel"])] += 1
                providers[str(adapted["dataset_provider"])] += 1
                identifiers[str(adapted["EventCode"])] += 1
                timestamp_sources[str(adapted["timestamp_source_field"])] += 1
                for field in ("EventCode", "event_epoch", "dataset_host"):
                    if adapted[field] in (None, ""):
                        missing[field] += 1
                if adapted["dataset_host"]:
                    hosts.add(adapted["dataset_host"])
                epoch = adapted["event_epoch"]
                if epoch is not None:
                    first_epoch = epoch if first_epoch is None else min(first_epoch, epoch)
                    last_epoch = epoch if last_epoch is None else max(last_epoch, epoch)
                if adapted["dataset_channel"] == "Microsoft-Windows-Sysmon/Operational" and adapted["EventCode"] in (1, 10):
                    event_id = str(adapted["EventCode"])
                    relevant[event_id] += 1
                    required = ("Image", "CommandLine") if event_id == "1" else ("SourceImage", "TargetImage", "GrantedAccess")
                    for field in (*required, "User", "SourceUser"):
                        if adapted.get(field) in (None, ""):
                            missing["sysmon_" + event_id + ":" + field] += 1
    return {"dataset_id": DATASET, "source_revision": REVISION, "archive_sha256": digest,
            "archive_bytes": Path(archive).stat().st_size, "member": member.filename,
            "member_bytes": total_bytes, "member_sha256": source_hash.hexdigest(),
            "normalized_file": normalized_path.relative_to(ROOT).as_posix(),
            "normalized_sha256": sha256(normalized_path), "normalized_bytes": normalized_path.stat().st_size,
            "records": records, "channel_counts": dict(channels), "provider_counts": dict(providers),
            "event_id_counts": dict(identifiers), "sysmon_candidate_input_counts": dict(relevant),
            "timestamp_source_counts": dict(timestamp_sources), "missing_fields": dict(missing),
            "distinct_hosts": len(hosts), "first_event_epoch": first_epoch, "last_event_epoch": last_epoch,
            "max_source_line_bytes": max_source_line, "max_normalized_line_bytes": max_output_line,
            "offline_status": "FORMAT_MAPPING_INSPECTED", "splunk_status": "Chưa kiểm thử",
            "label_granularity": "scenario only; not event-level ground truth",
            "exposure_status": "pilot_reviewed", "detection_rules_changed": False}


def append_manifest(report):
    path = ROOT / "evaluation/external_validation_manifest.csv"
    with path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        fields, rows = reader.fieldnames, list(reader)
    matching = [row for row in rows if row["dataset_id"] == DATASET]
    if matching:
        if (len(matching) != 1 or matching[0]["sha256"] != report["archive_sha256"]
                or matching[0]["source_revision"] != REVISION
                or matching[0]["rule_snapshot"] != "sha256:" + report["rules"]["catalog_sha256"]):
            raise ValueError("Existing manifest record differs; review instead of overwriting it.")
        return  # Preserve any later user-entered validation status.
    row = dict.fromkeys(fields, "")
    row.update(dataset_id=DATASET, technique_ids="T1003.001", source_url=REPOSITORY + SOURCE_PATH,
               source_revision=REVISION, sample_path=(CACHE / "empire_mimikatz_logonpasswords.zip").relative_to(ROOT).as_posix(),
               sha256=report["archive_sha256"], format="ZIP/NDJSON", label_source=DOC_URL,
               license_name="MIT (upstream repository)", license_url=REPOSITORY + "LICENSE",
               intended_use="pilot", exposure_status="pilot_reviewed",
               rule_snapshot="sha256:" + report["rules"]["catalog_sha256"],
               validation_status="Offline format/mapping checked; Splunk: Chưa kiểm thử",
               notes="Scenario label only; archive hash; derived member/output hashes in pilot report; no detection rule changes")
    with path.open("a", encoding="utf-8", newline="") as handle:
        csv.DictWriter(handle, fieldnames=fields, lineterminator="\n").writerow(row)


def preserve_verification(report, previous):
    identity = ("archive_sha256", "normalized_sha256", "source_revision")
    if (all(report.get(key) == previous.get(key) for key in identity)
            and report["rules"]["catalog_sha256"] == previous.get("rules", {}).get("catalog_sha256")
            and isinstance(previous.get("splunk_verification"), dict)):
        report["splunk_verification"] = previous["splunk_verification"]
        report["splunk_status"] = previous["splunk_status"]
        if isinstance(previous.get("retrieval_evidence"), dict):
            report["retrieval_evidence"] = previous["retrieval_evidence"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fetch", action="store_true", help="Download only this fixed pinned log archive and license")
    args = parser.parse_args()
    snapshot = verify_rule_snapshot()
    CACHE.mkdir(parents=True, exist_ok=True)
    archive = CACHE / "empire_mimikatz_logonpasswords.zip"
    if args.fetch:
        download(SOURCE_PATH, archive, 2 * 1024 * 1024)
        download("LICENSE", CACHE / "LICENSE.upstream", 65536)
    if not archive.is_file() or not (CACHE / "LICENSE.upstream").is_file():
        raise ValueError("Missing pinned archive/license; use --fetch.")
    report = prepare_archive(archive, CACHE)
    if verify_rule_snapshot() != snapshot:
        raise ValueError("Rule snapshot changed during pilot preparation.")
    report["rules"] = snapshot
    report["license_sha256"] = sha256(CACHE / "LICENSE.upstream")
    report_path = ROOT / "evaluation/pilot_reports/SDWIN-190518202151.json"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    if report_path.exists():
        preserve_verification(report, json.loads(report_path.read_text(encoding="utf-8")))
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    append_manifest(report)
    print(json.dumps(report, indent=2, ensure_ascii=False))  # Counts/schema only; no raw commands or credential values.


if __name__ == "__main__":
    main()

"""Week 11: turn the Splunk Attack Data files of one dataset into a JSONL file ready to ingest.

Data only: nothing in the files is executed. Every file must match the SHA256 that
evaluation/external_validation_manifest_sad.csv committed before the download. The files are
XmlWinEventLog text (one <Event> element per event, on one line or several); each event
becomes one JSON object with the same added fields as the week 9 OTRF adapter
(prepare_external.py), so the same routing in front of the frozen searches works:

  EventCode, event_epoch, timestamp_source_field, dataset_id, dataset_host,
  dataset_channel, source_line (1-based event number across the dataset's files), source_file.

Fields kept: every named <Data> of EventData, plus Channel, Computer, EventRecordID,
ProviderName and UserID from <System>, all as strings. Prints counts only (channels, event
IDs, time range, events over Splunk's default 10,000-byte TRUNCATE), never field values,
and writes the same counts to evaluation/external_reports/<dataset_id>-prepare.json.

    python -I evaluation/prepare_external_sad.py SAD-T1059.001-powershell_github
    python -I evaluation/prepare_external_sad.py --all
"""
import argparse
from collections import Counter
import csv
import datetime as dt
import hashlib
import json
from pathlib import Path
import re
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "evaluation" / "external_validation_manifest_sad.csv"
CACHE = ROOT / "evaluation" / "cache" / "sad"
REPORTS = ROOT / "evaluation" / "external_reports"
MAX_FILE = 64 * 1024 * 1024
SPLUNK_TRUNCATE = 10000
DATASET_RE = re.compile(r"^SAD-T\d{4}(\.\d{3})?-[A-Za-z0-9_]+$")
EVENT_RE = re.compile(r"<Event[\s>].*?</Event>", re.S)
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
OWN_FIELDS = ("EventCode", "event_epoch", "timestamp_source_field", "dataset_id", "dataset_host",
              "dataset_channel", "source_line", "source_file")
SYSTEM_FIELDS = ("Channel", "Computer", "EventRecordID", "ProviderName", "UserID")


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def manifest_rows():
    with MANIFEST.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def manifest_row(dataset):
    rows = [r for r in manifest_rows() if r["dataset_id"] == dataset]
    if len(rows) != 1:
        raise ValueError(f"{dataset}: expected exactly one manifest row, found {len(rows)}.")
    return rows[0]


def parse_time(value, assume_utc):
    """ISO time to epoch seconds. Windows writes 7-9 fractional digits; keep 6. Some files
    (the snapattack sets) write "2023-01-26 10:11:12.123456 UTC" instead of ISO with Z."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = re.sub(r"\s*UTC$", "+00:00", value.strip()).replace("Z", "+00:00")
    text = re.sub(r"(\.\d{6})\d+", r"\1", text)
    try:
        parsed = dt.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        if not assume_utc:
            return None
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.timestamp()


def adapt_event(xml_text, number, dataset, source_file):
    """One <Event> element to one flat dict. Refuses DTDs (no entity expansion)."""
    if "<!DOCTYPE" in xml_text or "<!ENTITY" in xml_text:
        raise ValueError(f"event {number}: DTD or entity declaration refused.")
    root = ET.fromstring(xml_text)
    system = root.find(f"{NS}System")
    if system is None:
        raise ValueError(f"event {number}: no <System> element.")
    out = {}
    data_parent = root.find(f"{NS}EventData")
    if data_parent is not None:
        for data in data_parent.findall(f"{NS}Data"):
            name = data.get("Name")
            if name:
                out[name] = data.text or ""
    clash = [name for name in OWN_FIELDS + SYSTEM_FIELDS if name in out]
    if clash:
        raise ValueError(f"event {number}: EventData already has field(s) {clash}.")
    provider = system.find(f"{NS}Provider")
    security = system.find(f"{NS}Security")
    system_values = {
        "Channel": system.findtext(f"{NS}Channel"),
        "Computer": system.findtext(f"{NS}Computer"),
        "EventRecordID": system.findtext(f"{NS}EventRecordID"),
        "ProviderName": provider.get("Name") if provider is not None else None,
        "UserID": security.get("UserID") if security is not None else None,
    }
    out.update({k: v for k, v in system_values.items() if v})
    try:
        code = int(system.findtext(f"{NS}EventID") or "")
    except ValueError:
        code = None
    # Same order as the OTRF adapter: Sysmon UtcTime (UTC by definition), then SystemTime.
    epoch, stamp = parse_time(out.get("UtcTime"), True), "UtcTime"
    if epoch is None:
        created = system.find(f"{NS}TimeCreated")
        epoch = parse_time(created.get("SystemTime") if created is not None else None, False)
        stamp = "SystemTime" if epoch is not None else None
    out.update(EventCode=code, event_epoch=epoch, timestamp_source_field=stamp, dataset_id=dataset,
               dataset_host=system_values["Computer"], dataset_channel=system_values["Channel"],
               source_line=number, source_file=source_file)
    return out


def prepare(dataset):
    row = manifest_row(dataset)
    names, shas = row["log_files"].split(";"), row["sha256"].split(";")
    out_dir = CACHE / dataset
    source_name = f"sad_{dataset}_normalized.jsonl"
    out_path = out_dir / source_name
    files, lines = [], []
    number = 0
    for name, expected in zip(names, shas):
        path = out_dir / name
        if path.stat().st_size > MAX_FILE:
            raise ValueError(f"{dataset}/{name}: file over the size bound.")
        data = path.read_bytes()
        if sha256_bytes(data) != expected:
            raise ValueError(f"{dataset}/{name}: SHA256 differs from the manifest; do not ingest these bytes.")
        text = data.decode("utf-8-sig")
        events = EVENT_RE.findall(text)
        files.append({"file": name, "sha256": expected, "bytes": len(data), "events": len(events)})
        for xml_text in events:
            number += 1
            lines.append(adapt_event(xml_text, number, dataset, name))
    if not lines:
        raise ValueError(f"{dataset}: no events.")
    channels, codes, stamps, missing = Counter(), Counter(), Counter(), Counter()
    hosts, over, first, last = set(), 0, None, None
    with out_path.open("w", encoding="utf-8", newline="\n") as output:
        for event in lines:
            encoded = json.dumps(event, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            output.write(encoded + "\n")
            over += len(encoded.encode("utf-8")) > SPLUNK_TRUNCATE
            channels[str(event["dataset_channel"])] += 1
            codes[f'{event["dataset_channel"]}:{event["EventCode"]}'] += 1
            stamps[str(event["timestamp_source_field"])] += 1
            for field in ("EventCode", "event_epoch", "dataset_host"):
                if event[field] in (None, ""):
                    missing[field] += 1
            if event["dataset_host"]:
                hosts.add(event["dataset_host"].lower())
            if event["event_epoch"] is not None:
                first = event["event_epoch"] if first is None else min(first, event["event_epoch"])
                last = event["event_epoch"] if last is None else max(last, event["event_epoch"])
    utc = lambda t: dt.datetime.fromtimestamp(t, dt.timezone.utc).isoformat() if t is not None else None
    report = {
        "dataset_id": dataset, "target_rule": row["target_rule"], "files": files,
        "normalized_file": out_path.relative_to(ROOT).as_posix(), "source": source_name,
        "normalized_sha256": sha256_bytes(out_path.read_bytes()), "events": len(lines),
        "events_over_splunk_truncate": over, "distinct_hosts": len(hosts),
        "channel_counts": dict(channels.most_common()), "event_id_counts": dict(sorted(codes.items())),
        "timestamp_source_counts": dict(stamps), "missing_fields": dict(missing),
        "first_event_utc": utc(first), "last_event_utc": utc(last),
        "window_seconds": round(last - first, 3) if first is not None else None,
        "prepared_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "detection_rules_changed": False,
    }
    REPORTS.mkdir(parents=True, exist_ok=True)
    (REPORTS / f"{dataset}-prepare.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("dataset_id", nargs="?")
    parser.add_argument("--all", action="store_true", help="every dataset of the manifest")
    args = parser.parse_args()
    if args.all == bool(args.dataset_id):
        raise SystemExit("give one dataset_id or --all")
    targets = [r["dataset_id"] for r in manifest_rows()] if args.all else [args.dataset_id]
    for dataset in targets:
        if not DATASET_RE.fullmatch(dataset):
            raise SystemExit(f"dataset_id must look like SAD-T1059.001-name, got {dataset}")
        try:
            report = prepare(dataset)
        except OSError as error:
            # Windows reports a file blocked by antivirus as EINVAL (ERROR_VIRUS_INFECTED).
            if error.errno == 22:
                raise SystemExit(f"{dataset}: a file was blocked, most likely quarantined by Microsoft "
                                 "Defender (attack strings in the log text). See EXTERNAL-VALIDATION.md.") from None
            raise
        short = lambda channel: channel.replace("Microsoft-Windows-", "").split("/")[0]
        codes = ", ".join(f"{short(k.rsplit(':', 1)[0])}:{k.rsplit(':', 1)[1]}={v}"
                          for k, v in report["event_id_counts"].items())
        print(f"{dataset}: {report['events']} events, window {report['window_seconds']} s, "
              f"over 10 KB {report['events_over_splunk_truncate']}, missing {report['missing_fields'] or '-'}; {codes}")


if __name__ == "__main__":
    main()

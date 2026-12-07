"""Week 9: turn one formal_holdout OTRF archive into a JSONL file ready to ingest.

Data only: the archive is never executed. The archive must match the SHA256 that
evaluation/external_validation_manifest.csv committed before it was opened. Prints counts
only (channels, event IDs, time range), never commands or field values, and writes the
same counts to evaluation/external_reports/<dataset_id>-prepare.json.

    python -I evaluation/prepare_external.py SDWIN-201018195009
"""
import argparse
from collections import Counter
import csv
import datetime as dt
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import zipfile

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "evaluation" / "external_validation_manifest.csv"
REPORTS = ROOT / "evaluation" / "external_reports"
MAX_EXPANDED = 64 * 1024 * 1024
MAX_LINE = 8 * 1024 * 1024
DATASET_RE = re.compile(r"^SDWIN-\d{12}$")
# Added by this script; a source field with the same name would be overwritten, so refuse it.
OWN_FIELDS = ("EventCode", "event_epoch", "timestamp_source_field", "dataset_id", "dataset_host",
              "dataset_channel", "source_line")


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def manifest_row(dataset):
    with MANIFEST.open(encoding="utf-8", newline="") as handle:
        rows = [r for r in csv.DictReader(handle) if r["dataset_id"] == dataset]
    if len(rows) != 1:
        raise ValueError(f"{dataset}: expected exactly one manifest row, found {len(rows)}.")
    row = rows[0]
    if row["intended_use"] != "formal_holdout":
        raise ValueError(f"{dataset}: not a formal_holdout row; the pilot has its own script.")
    return row


def event_epoch(event):
    """Same order as the pilot: Sysmon UtcTime (UTC by definition), then @timestamp/EventTime
    only when they carry a timezone. Never guess the timezone of a collector timestamp."""
    for name in ("UtcTime", "@timestamp", "EventTime"):
        value = event.get(name)
        if not isinstance(value, str) or not value.strip():
            continue
        try:
            parsed = dt.datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:
            continue
        if parsed.tzinfo is None:
            if name != "UtcTime":
                continue
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.timestamp(), name
    return None, None


def adapt_event(event, line_number, dataset):
    """Keep every scalar field (the searches need different ones per rule), add the fields
    the lab searches route on, and nothing else. Nested values are dropped."""
    if not isinstance(event, dict):
        raise ValueError(f"line {line_number}: expected one JSON object per line.")
    clash = [name for name in OWN_FIELDS if name in event]
    if clash:
        raise ValueError(f"line {line_number}: source already has field(s) {clash}.")
    out = {k: v for k, v in event.items() if v is None or isinstance(v, (str, int, float, bool))}
    identifier = event.get("EventID")
    try:
        identifier = None if isinstance(identifier, bool) or identifier is None else int(identifier)
    except (TypeError, ValueError):
        identifier = None
    epoch, source_field = event_epoch(event)
    host = event.get("Hostname")
    out.update(EventCode=identifier, event_epoch=epoch, timestamp_source_field=source_field,
               dataset_id=dataset, dataset_host=host if isinstance(host, str) else None,
               dataset_channel=event.get("Channel"), source_line=line_number)
    # CD-001 parses GrantedAccess as a hex string; NXLog sometimes stores it as a number.
    if isinstance(out.get("GrantedAccess"), int) and not isinstance(out["GrantedAccess"], bool):
        out["GrantedAccess"] = hex(out["GrantedAccess"])
    return out


def prepare(dataset):
    row = manifest_row(dataset)
    archive = ROOT / row["sample_path"]
    digest = sha256(archive)
    if digest != row["sha256"]:
        raise ValueError(f"{dataset}: archive SHA256 differs from the manifest; do not ingest these bytes.")
    out_dir = archive.parent
    source_name = f"otrf_{dataset}_normalized.jsonl"
    out_path = out_dir / source_name
    channels, codes, stamp_fields, missing = Counter(), Counter(), Counter(), Counter()
    hosts, records, first, last, expanded = set(), 0, None, None, 0
    with zipfile.ZipFile(archive) as zipped:
        members = [m for m in zipped.infolist() if not m.is_dir()]
        if len(members) != 1:
            raise ValueError(f"{dataset}: expected one JSON member, found {len(members)}.")
        member = members[0]
        name = PurePosixPath(member.filename)
        if name.is_absolute() or ".." in name.parts or name.suffix.lower() != ".json" or member.file_size > MAX_EXPANDED:
            raise ValueError(f"{dataset}: unexpected ZIP member or size.")
        with zipped.open(member) as source, out_path.open("wb") as output:
            line_number = 0
            while line := source.readline(MAX_LINE + 1):
                line_number += 1
                expanded += len(line)
                if len(line) > MAX_LINE or expanded > MAX_EXPANDED:
                    raise ValueError(f"{dataset}: line or expanded size over the bound.")
                if not line.strip():
                    continue
                event = adapt_event(json.loads(line.decode("utf-8-sig")), line_number, dataset)
                output.write((json.dumps(event, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8"))
                records += 1
                channels[str(event["dataset_channel"])] += 1
                codes[f'{event["dataset_channel"]}:{event["EventCode"]}'] += 1
                stamp_fields[str(event["timestamp_source_field"])] += 1
                for field in ("EventCode", "event_epoch", "dataset_host"):
                    if event[field] in (None, ""):
                        missing[field] += 1
                if event["dataset_host"]:
                    hosts.add(event["dataset_host"].lower())
                if event["event_epoch"] is not None:
                    first = event["event_epoch"] if first is None else min(first, event["event_epoch"])
                    last = event["event_epoch"] if last is None else max(last, event["event_epoch"])
    if not records:
        raise ValueError(f"{dataset}: archive has no events.")
    report = {
        "dataset_id": dataset, "target_rule": row["target_rule"], "archive_sha256": digest,
        "member": member.filename, "member_bytes": expanded,
        "normalized_file": out_path.relative_to(ROOT).as_posix(), "source": source_name,
        "normalized_sha256": sha256(out_path), "events": records,
        "distinct_hosts": len(hosts), "channel_counts": dict(channels.most_common()),
        "event_id_counts": dict(sorted(codes.items())), "timestamp_source_counts": dict(stamp_fields),
        "missing_fields": dict(missing),
        "first_event_utc": dt.datetime.fromtimestamp(first, dt.timezone.utc).isoformat() if first else None,
        "last_event_utc": dt.datetime.fromtimestamp(last, dt.timezone.utc).isoformat() if last else None,
        "prepared_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "detection_rules_changed": False,
    }
    REPORTS.mkdir(parents=True, exist_ok=True)
    (REPORTS / f"{dataset}-prepare.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("dataset_id")
    args = parser.parse_args()
    if not DATASET_RE.fullmatch(args.dataset_id):
        raise SystemExit("dataset_id must look like SDWIN-201018195009")
    try:
        report = prepare(args.dataset_id)
    except OSError as error:
        # Windows reports a file blocked by antivirus as EINVAL (ERROR_VIRUS_INFECTED).
        if error.errno == 22:
            raise SystemExit(f"{args.dataset_id}: the output file was blocked, most likely quarantined by "
                             "Microsoft Defender (attack strings in the log text). See EXTERNAL-VALIDATION.md.") from None
        raise
    print(json.dumps(report, indent=2))
    print(f"\nUpload {report['normalized_file']} to index external_validation, sourcetype _json, "
          f"host external-holdout-input; expect source=\"{report['source']}\" with {report['events']} events.")


if __name__ == "__main__":
    main()

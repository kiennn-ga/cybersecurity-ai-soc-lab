"""Container-local helper restricted to one external_validation pilot source."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = "https://127.0.0.1:8089"
INDEX = "external_validation"
SOURCE = "otrf_SDWIN-190518202151_normalized.jsonl"
EXPECTED_SHA256 = "b75722f2154868ae417ce5f41ecf364e4f71358de18c0753f29d0b2f22ca51cf"
EXPECTED_EVENTS = 6026
LEDGER = Path("/tmp/soc-lab-otrf-pilot-ingest.json")


class PilotAPI:
    def __init__(self):
        password = os.environ.get("SPLUNK_PASSWORD", "")
        if not password:
            raise ValueError("Container has no SPLUNK_PASSWORD; use the documented UI path instead.")
        user = os.environ.get("SPLUNK_ADMIN_USER", "admin")
        self.authorization = "Basic " + base64.b64encode((user + ":" + password).encode()).decode()
        # Only the hard-coded loopback development endpoint uses the self-signed certificate.
        self.context = ssl._create_unverified_context()

    def request(self, path, values=None, raw=None, method=None):
        if not path.startswith("/services/") or ".." in path:
            raise ValueError("Unexpected management path.")
        if values is not None and raw is not None:
            raise ValueError("Choose form or raw body.")
        body = urllib.parse.urlencode(values).encode() if values is not None else raw
        headers = {"Authorization": self.authorization,
                   "Content-Type": "application/x-www-form-urlencoded" if values is not None else "application/octet-stream"}
        request = urllib.request.Request(BASE + path, data=body, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, context=self.context, timeout=25) as response:
                return response.read()
        except urllib.error.HTTPError as error:
            # Do not echo response bodies, auth headers, environment or raw data.
            raise RuntimeError("Splunk HTTP " + str(error.code) + " at " + path.split("?")[0]) from None

    def index_exists(self):
        try:
            value = json.loads(self.request("/services/data/indexes/" + INDEX + "?output_mode=json"))
            return bool(value.get("entry"))
        except RuntimeError as error:
            if str(error).startswith("Splunk HTTP 404 "):
                return False
            raise

    def search(self, query):
        results = []
        response = self.request("/services/search/v2/jobs/export", values={
            "search": "search " + query, "output_mode": "json", "preview": "false"})
        for line in response.splitlines():
            item = json.loads(line)
            if item.get("messages") and any(msg.get("type") == "ERROR" for msg in item["messages"]):
                raise RuntimeError("Splunk search returned an error; inspect the scoped query in the UI.")
            if "result" in item and not item.get("preview", False):
                results.append(item["result"])
        return results

    def source_count(self):
        query = 'index=external_validation source="' + SOURCE + '" earliest=0 latest=now | stats count AS events'
        rows = self.search(query)
        if len(rows) != 1:
            raise RuntimeError("Could not verify source count; do not ingest.")
        return int(rows[0]["events"])

    def status(self):
        value = json.loads(self.request("/services/server/info?output_mode=json"))
        exists = self.index_exists()
        return {"server_version": value["entry"][0]["content"].get("version"),
                "index": INDEX, "index_exists": exists, "source": SOURCE,
                "source_events": self.source_count() if exists else 0}

    def ingest(self, data_path):
        path = Path(data_path)
        if path.stat().st_size > 16 * 1024 * 1024:
            raise ValueError("Unexpected projection size.")
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != EXPECTED_SHA256 or len(data.splitlines()) != EXPECTED_EVENTS:
            raise ValueError("Projection hash/record count mismatch; no index mutation performed.")
        exists = self.index_exists()
        if exists:
            count = self.source_count()
            if count == EXPECTED_EVENTS:
                return {"outcome": "ALREADY_PRESENT_NO_REUPLOAD", "source_events": count}
            if count:
                raise ValueError("Source has a partial/different count; stop instead of duplicating events.")
        if LEDGER.exists():
            raise ValueError("A previous ingest was reserved; verify its status instead of resending.")
        if not exists:
            self.request("/services/data/indexes?output_mode=json", values={
                "name": INDEX, "maxTotalDataSizeMB": "1024", "frozenTimePeriodInSecs": "315360000"})
            if not self.index_exists():
                raise RuntimeError("External index creation could not be verified.")
        with LEDGER.open("x", encoding="utf-8") as handle:
            json.dump({"index": INDEX, "source": SOURCE, "sha256": EXPECTED_SHA256,
                       "expected_events": EXPECTED_EVENTS, "outcome": "RESERVED_NO_RETRY"}, handle)
        parameters = urllib.parse.urlencode({"index": INDEX, "source": SOURCE,
                                             "sourcetype": "_json", "host": "external-pilot-input"})
        self.request("/services/receivers/stream?" + parameters, raw=data, method="POST")
        observed = 0
        for _ in range(12):
            observed = self.source_count()
            if observed >= EXPECTED_EVENTS:
                break
            time.sleep(2)
        outcome = "INGEST_COUNT_CONFIRMED" if observed == EXPECTED_EVENTS else "COUNT_NOT_CONFIRMED_STOP_NO_REUPLOAD"
        result = {"index": INDEX, "source": SOURCE, "sha256": EXPECTED_SHA256,
                  "source_events": observed, "outcome": outcome}
        LEDGER.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("status", "ingest", "raw-check", "pilot-search"))
    parser.add_argument("file", nargs="?")
    args = parser.parse_args()
    api = PilotAPI()
    if args.phase == "status":
        result = api.status()
    elif args.phase == "ingest":
        if not args.file:
            raise ValueError("Provide the pinned projection path.")
        result = api.ingest(args.file)
    else:
        permitted = {"raw-check": "external_pilot_raw.spl", "pilot-search": "external_pilot_credential.spl"}
        path = Path(args.file or "")
        if path.name != permitted[args.phase]:
            raise ValueError("Only the named pilot query is accepted.")
        query = path.read_text(encoding="utf-8").strip()
        if not query.startswith('index=external_validation source="' + SOURCE + '" earliest=0 latest=now\n'):
            raise ValueError("Query must be scoped to the single external pilot source.")
        result = {"phase": args.phase, "results": api.search(query)}
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, RuntimeError, urllib.error.URLError) as failure:
        print(json.dumps({"status": "STOP", "reason": str(failure)}))
        raise SystemExit(1)

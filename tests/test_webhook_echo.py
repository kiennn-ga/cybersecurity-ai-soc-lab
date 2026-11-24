"""Synthetic receiver tests only: localhost/temp SQLite, no VM or Splunk calls."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import http.client
import importlib.util
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("webhook_echo", ROOT / "tools/webhook_echo.py")
ECHO = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ECHO)


def result(rule="PS-001", identity="synthetic-a"):
    tier, techniques, codes = ECHO.RULES[rule]
    row = dict(schema_version="1.0", rule_id=rule, tier=tier, technique=techniques,
               verdict="needs_context", _time="1800000000", host="SYNTHETIC-HOST",
               User="synthetic-user", Image="N/A", CommandLine="SYNTHETIC ONLY",
               ParentImage="N/A", ParentCommandLine="N/A", EventCode=str(min(codes)),
               event_key="v1:" + hashlib.sha256(identity.encode()).hexdigest())
    if rule == "BF-001":
        row.update(src_ip="192.0.2.1", domain="synthetic.invalid", failed_events="5",
                   bucket_start="1800000000", first_seen="1800000001.25",
                   last_seen="1800000299", logon_types="[3,10]", authentication_packages='["NTLM"]')
    elif rule == "CD-001":
        row.update(candidate_alert="1", signal="suspicious_dump_command", priority="medium",
                   TargetImage="N/A", GrantedAccess="N/A")
    elif rule == "PERSIST-REVIEW":
        row.update(activity_type="scheduled_task_command", priority="review",
                   TaskName="N/A", TaskContent="N/A", TargetObject="N/A", Details="N/A")
    return row


@contextmanager
def running(ledger, max_body=1048576):
    server = ECHO.EchoServer(("127.0.0.1", 0), ledger, max_body=max_body)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def post(server, payload=None, raw=None, content_type="application/json", path="/webhook"):
    body = raw if raw is not None else json.dumps(payload).encode()
    client = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=10)
    try:
        client.request("POST", path, body=body, headers={"Content-Type": content_type})
        response = client.getresponse()
        return response.status, json.loads(response.read())
    finally:
        client.close()


class ReceiverTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "evidence.sqlite3"
        self.ledger = ECHO.Ledger(self.path, "synthetic-tests", "synthetic")

    def test_redacted_week5_payload_fixtures_are_accepted(self):
        fixtures = ROOT / "ai-service/tests/fixtures/payloads"
        expected = {
            "ps-001-1.json": ("PS-001", 1, "alert"),
            "ps-001-4104.json": ("PS-001", 4104, "alert"),
            "persist-review-4698.json": ("PERSIST-REVIEW", 4698, "review"),
            "cd-001-10.json": ("CD-001", 10, "priority"),
            "bf-001-4625.json": ("BF-001", 4625, "alert"),
        }
        self.assertEqual({path.name for path in fixtures.glob("*.json")}, set(expected))
        with running(self.ledger) as server:
            for name, (rule, code, tier) in expected.items():
                with self.subTest(fixture=name):
                    payload = json.loads((fixtures / name).read_text(encoding="utf-8"))
                    row, _ = ECHO.validate(payload)
                    self.assertEqual((row["rule_id"], row["EventCode"], row["tier"]), (rule, code, tier))
                    self.assertEqual(payload["run_id"], f"fixture-week5-{rule.lower()}")
                    self.assertEqual(row["verdict"], "needs_context")
                    status, reply = post(server, payload)
                    self.assertEqual(status, 200)
                    self.assertEqual(reply["status"], "accepted")

    def test_four_rules_normalized_and_persistence_stays_review(self):
        with running(self.ledger) as server:
            for rule in ECHO.RULES:
                status, reply = post(server, {"sid": "synthetic-sid", "search_name": "synthetic-search",
                                              "result": result(rule, rule)})
                self.assertEqual((status, reply["status"]), (200, "accepted"))
        with self.ledger.connect() as db:
            records = db.execute("SELECT normalized_json,correlation_json,evidence_kind FROM requests").fetchall()
        self.assertEqual(len(records), 4)
        for normalized, correlation, kind in records:
            row = json.loads(normalized)
            self.assertIsInstance(row["_time"], (float, int))
            self.assertIsInstance(row["EventCode"], int)
            self.assertEqual(row["verdict"], "needs_context")
            self.assertEqual(json.loads(correlation)["sid"], "synthetic-sid")
            self.assertEqual(kind, "synthetic")
            if row["rule_id"] == "BF-001":
                self.assertEqual(row["logon_types"], [3, 10])
                self.assertIsInstance(row["failed_events"], int)
            if row["rule_id"] == "PERSIST-REVIEW":
                self.assertEqual(row["tier"], "review")

    def test_two_keys_duplicate_and_restart(self):
        with running(self.ledger) as server:
            self.assertEqual(post(server, result())[1]["status"], "accepted")
            self.assertEqual(post(server, result(identity="synthetic-b"))[1]["status"], "accepted")
            self.assertEqual(post(server, result())[1]["status"], "duplicate")
        restarted = ECHO.Ledger(self.path, "synthetic-restart", "synthetic")
        with running(restarted) as server:
            self.assertEqual(post(server, result())[1]["status"], "duplicate")
        self.assertEqual(restarted.summary(), dict(recorded_posts=4, valid_posts=4, unique_events=2,
                                                  duplicate_posts=2, rejected_posts=0))
        with restarted.connect() as db:
            runs = [row[0] for row in db.execute("SELECT run_id FROM requests ORDER BY id")]
        self.assertEqual(runs[-1], "synthetic-restart")

    def test_concurrent_same_key_commits_once(self):
        with running(self.ledger) as server, ThreadPoolExecutor(max_workers=8) as pool:
            replies = list(pool.map(lambda _: post(server, result()), range(12)))
        self.assertTrue(all(status == 200 for status, _ in replies))
        self.assertEqual(sum(reply["status"] == "accepted" for _, reply in replies), 1)
        self.assertEqual(self.ledger.summary()["duplicate_posts"], 11)

    def test_bad_json_schema_and_secrets_are_not_stored_as_payloads(self):
        missing = result()
        del missing["event_key"]
        sensitive = {"result": result(), "authorization": "SYNTHETIC-SECRET-SENTINEL"}
        with running(self.ledger) as server:
            self.assertEqual(post(server, raw=b'{"password":"SYNTHETIC-SECRET-SENTINEL"')[0], 400)
            self.assertEqual(post(server, missing)[0], 422)
            self.assertEqual(post(server, sensitive)[0], 422)
        with self.ledger.connect() as db:
            rows = db.execute("SELECT raw_body,normalized_json,error_code FROM requests").fetchall()
            self.assertEqual(db.execute("SELECT count(*) FROM events").fetchone()[0], 0)
        self.assertTrue(all(raw is None and norm is None for raw, norm, _ in rows))
        self.assertNotIn("SYNTHETIC-SECRET-SENTINEL", str(rows))
        self.assertEqual(self.ledger.summary()["rejected_posts"], 3)

    def test_duplicate_json_keys_nonfinite_exponent_and_bad_utf8(self):
        with running(self.ledger) as server:
            for raw in (b'{"result":{},"result":{}}', b'{"x":NaN}', b'{"x":1e0}', b'\xff'):
                with self.subTest(raw=raw):
                    self.assertEqual(post(server, raw=raw)[0], 400)

    def test_missing_fields_wrong_mapping_and_unicode(self):
        with running(self.ledger) as server:
            for field in ECHO.COMMON_STRINGS + ("_time", "EventCode"):
                broken = result()
                del broken[field]
                with self.subTest(missing=field):
                    self.assertEqual(post(server, broken)[0], 422)
            for field, value in (("tier", "review"), ("technique", ["T1059.001"]),
                                 ("verdict", "malicious"), ("host", "N/A"),
                                 ("CommandLine", "\ud800"), ("User", " ")):
                broken = result()
                broken[field] = value
                with self.subTest(field=field):
                    self.assertEqual(post(server, broken)[0], 422)

    def test_invalid_numbers_and_bucket_boundary(self):
        with running(self.ledger) as server:
            for field, value in (("failed_events", True), ("failed_events", 5.5),
                                 ("failed_events", "4"), ("_time", "NaN"), ("_time", None),
                                 ("_time", "1e9"), ("bucket_start", "1800000001"),
                                 ("last_seen", "1800000300"), ("first_seen", "1799999999"),
                                 ("logon_types", "[true]"), ("logon_types", "[2]"),
                                 ("authentication_packages", "[null]")):
                broken = result("BF-001")
                broken[field] = value
                with self.subTest(field=field, value=value):
                    self.assertEqual(post(server, broken)[0], 422)
            # Native JSON numeric values and empty packages have defined semantics.
            good = result("BF-001")
            good.update(failed_events=5, _time=1800000000.0, bucket_start=1800000000,
                        first_seen=1800000000, last_seen=1800000000, authentication_packages=[])
            self.assertEqual(post(server, good)[0], 200)

    def test_bf_count_update_retains_key_and_both_observations(self):
        first = result("BF-001")
        second = dict(first, failed_events="7", last_seen="1800000299.5")
        with running(self.ledger) as server:
            self.assertEqual(post(server, first)[1]["status"], "accepted")
            self.assertEqual(post(server, second)[1]["status"], "duplicate")
        with self.ledger.connect() as db:
            counts = [json.loads(row[0])["failed_events"] for row in
                      db.execute("SELECT normalized_json FROM requests ORDER BY id")]
        self.assertEqual(counts, [5, 7])
        self.assertEqual(self.ledger.summary()["unique_events"], 1)

    def test_credential_and_persistence_metadata(self):
        with running(self.ledger) as server:
            cd = result("CD-001")
            cd.update(EventCode="10", signal="lsass_memory_or_handle_access", TargetImage="synthetic-lsass", GrantedAccess="0x1010")
            self.assertEqual(post(server, cd)[0], 200)
            for row in (dict(cd, candidate_alert="0"), dict(cd, signal="lsass_unknown_access"),
                        dict(result("PERSIST-REVIEW"), priority="high"),
                        dict(result("PERSIST-REVIEW"), EventCode="4698")):
                self.assertEqual(post(server, row)[0], 422)

    def test_envelope_rejects_batch_and_preserves_raw_context(self):
        with running(self.ledger) as server:
            self.assertEqual(post(server, {"result": [result(), result(identity="b")]})[0], 422)
            payload = {"result": dict(result(), SourceImage="synthetic-source", CallTrace="synthetic-context")}
            self.assertEqual(post(server, payload)[0], 200)
        with self.ledger.connect() as db:
            raw, correlation = db.execute("SELECT raw_body,correlation_json FROM requests WHERE outcome='accepted'").fetchone()
        self.assertEqual(json.loads(raw), payload)
        self.assertEqual(json.loads(correlation), {})

    def test_body_limit_wrong_content_type_and_route(self):
        with running(self.ledger, max_body=2048) as server:
            self.assertEqual(post(server, raw=b"x" * 2049)[0], 413)
            self.assertEqual(post(server, result(), content_type="text/plain")[0], 415)
            self.assertEqual(post(server, result(), path="/elsewhere")[0], 404)
        self.assertEqual(self.ledger.summary()["recorded_posts"], 3)

    def test_storage_failure_returns_503_without_success(self):
        with running(self.ledger) as server:
            with patch.object(self.ledger, "record", side_effect=sqlite3.OperationalError("SYNTHETIC ERROR")):
                status, reply = post(server, result())
            self.assertEqual(status, 503)
            self.assertEqual(reply, {"error": "storage_unavailable"})
            self.assertEqual(server.storage_errors, 1)
            self.assertEqual(server.posts_seen, 1)
        self.assertEqual(self.ledger.summary()["recorded_posts"], 0)

    def test_transaction_rollback_does_not_leave_partial_evidence(self):
        with self.ledger.connect() as db:
            db.execute("CREATE TRIGGER fail_event BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT,'synthetic failure'); END")
        with running(self.ledger) as server:
            self.assertEqual(post(server, result())[0], 503)
        self.assertEqual(self.ledger.summary()["recorded_posts"], 0)
        self.assertEqual(self.ledger.summary()["unique_events"], 0)

    def test_fresh_process_reuses_ledger_after_abrupt_stop(self):
        def start():
            proc = subprocess.Popen(
                [sys.executable, "-B", str(ROOT / "tools/webhook_echo.py"), "--port", "0",
                 "--db", str(self.path), "--run-id", "synthetic-process"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            self.addCleanup(stop, proc)
            line = proc.stdout.readline()
            self.assertTrue(line, "receiver exited before startup")
            return proc, json.loads(line)["port"]

        def stop(proc):
            if proc.poll() is None:
                proc.terminate()
            proc.communicate(timeout=10)

        proc, port = start()
        address = type("Address", (), {"server_port": port})()
        self.assertEqual(post(address, result())[1]["status"], "accepted")
        stop(proc)
        proc2, port2 = start()
        address2 = type("Address", (), {"server_port": port2})()
        self.assertEqual(post(address2, result())[1]["status"], "duplicate")
        stop(proc2)
        self.assertEqual(self.ledger.summary()["unique_events"], 1)


if __name__ == "__main__":
    unittest.main()

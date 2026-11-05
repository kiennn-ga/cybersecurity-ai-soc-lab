"""No sockets: test bounded invocation, secret handling and session reservation."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("lateral_runner", ROOT / "attacks/lateral-movement/smbexec_hostname.py")
RUNNER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RUNNER)
SECRET = "SYNTHETIC_SECRET_FOR_TEST_ONLY"


class FakeSMB:
    instances = []
    fail = False
    server = RUNNER.EXPECTED_HOST

    def __init__(self, *args, **kwargs):
        self.logins = []
        self.closed = False
        type(self).instances.append(self)

    def login(self, *args):
        self.logins.append(args)
        print(SECRET)  # Backend noise must not reach console or evidence.
        if type(self).fail:
            raise RuntimeError(SECRET)

    def getServerName(self):
        return type(self).server

    def setTimeout(self, _seconds):
        pass

    def close(self):
        self.closed = True


class FakeBackend:
    calls = []
    timed_out = False

    def __init__(self, connection, share=None, logger=None, tries=None):
        self._SMBEXEC__serviceName = "FixtureService"

    def execute(self, command, output=False):
        type(self).calls.append((command, output))
        if type(self).timed_out:
            raise RUNNER.Deadline()
        print(SECRET)
        return b"WIN10-CLIENT\r\n"

    def finish(self):
        pass


class LateralRunnerTests(unittest.TestCase):
    def setUp(self):
        FakeSMB.instances = []
        FakeSMB.fail = False
        FakeSMB.server = RUNNER.EXPECTED_HOST
        FakeBackend.calls = []
        FakeBackend.timed_out = False

    def test_single_fixed_command_no_secret_in_output(self):
        captured = io.StringIO()
        with contextlib.redirect_stdout(captured):
            result = RUNNER.execute_once(FakeBackend, FakeSMB, RUNNER.TARGET, RUNNER.DOMAIN, "labuser", SECRET)
        self.assertEqual(result["outcome"], "HOSTNAME_OBSERVED_VERIFY_EVENTS")
        self.assertEqual(FakeBackend.calls, [("hostname", True)])
        self.assertEqual(FakeSMB.instances[0].logins, [("labuser", SECRET, RUNNER.DOMAIN)])
        self.assertTrue(FakeSMB.instances[0].closed)
        self.assertNotIn(SECRET, json.dumps(result) + captured.getvalue())

    def test_failed_login_does_not_retry_or_execute(self):
        FakeSMB.fail = True
        result = RUNNER.execute_once(FakeBackend, FakeSMB, RUNNER.TARGET, RUNNER.DOMAIN, "labuser", SECRET)
        self.assertEqual(len(FakeSMB.instances[0].logins), 1)
        self.assertEqual(FakeBackend.calls, [])
        self.assertNotIn(SECRET, json.dumps(result))

    def test_hostname_mismatch_and_timeout_stop(self):
        FakeSMB.server = "DC-SERVER"
        result = RUNNER.execute_once(FakeBackend, FakeSMB, RUNNER.TARGET, RUNNER.DOMAIN, "labuser", SECRET)
        self.assertEqual(result["outcome"], "HOSTNAME_MISMATCH_STOP")
        self.assertEqual(FakeBackend.calls, [])
        FakeSMB.server = RUNNER.EXPECTED_HOST
        FakeBackend.timed_out = True
        result = RUNNER.execute_once(FakeBackend, FakeSMB, RUNNER.TARGET, RUNNER.DOMAIN, "labuser", SECRET)
        self.assertEqual(result["outcome"], "TIMEOUT_STOP_VERIFY_TARGET")
        self.assertEqual(FakeBackend.calls, [("hostname", True)])

    def test_target_domain_account_and_local_file_guards(self):
        valid = {"TARGET_IP": RUNNER.TARGET, "LAB_ALLOWED_TARGETS": RUNNER.TARGET,
                 "TARGET_DOMAIN": RUNNER.DOMAIN, "TARGET_USER": "labuser"}
        self.assertEqual(RUNNER.validate_environment(valid), (RUNNER.TARGET, RUNNER.DOMAIN, "labuser"))
        for mutation in ({"TARGET_IP": "192.168.53.10"}, {"LAB_ALLOWED_TARGETS": ""},
                         {"TARGET_DOMAIN": "other.local"}, {"TARGET_USER": "users.txt/path"}):
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                RUNNER.validate_environment({**valid, **mutation})
        with tempfile.TemporaryDirectory() as temp, contextlib.chdir(temp):
            Path("hostname").write_text("not a command list", encoding="utf-8")
            with self.assertRaises(ValueError):
                RUNNER.validate_environment(valid)

    def test_evidence_and_reused_session_never_prompt_again(self):
        with tempfile.TemporaryDirectory() as temp:
            env = {"TARGET_IP": RUNNER.TARGET, "LAB_ALLOWED_TARGETS": RUNNER.TARGET,
                   "TARGET_DOMAIN": RUNNER.DOMAIN, "TARGET_USER": "labuser", "LAB_LOG_DIR": temp}
            metadata = {"netexec_version": "fixture", "backend_sha256": "a" * 64}
            with patch.dict(os.environ, env), patch.object(RUNNER, "load_backend", return_value=(FakeBackend, FakeSMB, metadata)), \
                    patch.object(RUNNER.sys.stdin, "isatty", return_value=True), \
                    patch.object(RUNNER.getpass, "getpass", return_value=SECRET) as prompt, \
                    contextlib.redirect_stdout(io.StringIO()) as console:
                self.assertEqual(RUNNER.main(["execute", "offline-fixture"]), 0)
                with self.assertRaises(FileExistsError):
                    RUNNER.main(["execute", "offline-fixture"])
            self.assertEqual(prompt.call_count, 1)
            evidence = Path(temp, "lateral/offline-fixture.json").read_text(encoding="utf-8")
            self.assertNotIn(SECRET, evidence + console.getvalue())
            self.assertEqual(json.loads(evidence)["command"], "hostname")


if __name__ == "__main__":
    unittest.main()

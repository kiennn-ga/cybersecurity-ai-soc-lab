"""Offline safety checks. No VM/network connections; standard library only."""
import datetime as dt
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('rdp_step', ROOT / 'attacks/bruteforce-rdp-smb/rdp_step.py')
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class RdpSafetyTests(unittest.TestCase):
    def state(self, purpose='B1'):
        return dict(SchemaVersion=1, Purpose=purpose, Account='test_rdp_b1' if purpose == 'B1' else 'test_lockout',
                    Domain='lab.local', TargetIP='192.168.53.20', Enabled=True, LockedOut=False,
                    PasswordExpired=False, Dedicated=True, SingleDC=True, Threshold=20, MaxBadPwdCount=0,
                    CheckedAt=dt.datetime.now(dt.timezone.utc).isoformat(), StateId='a' * 32)

    def validate(self, state):
        mode = 'rdp-b1' if state['Purpose'] == 'B1' else 'rdp-lockout'
        return runner.validate(state, mode, state['TargetIP'], state['Account'], state['Domain'], dt.datetime.now(dt.timezone.utc))

    def test_policy_and_account_guards(self):
        self.assertEqual(self.validate(self.state()), 1)
        self.assertEqual(self.validate(self.state('B2')), 40)
        for update in ({'Enabled': False}, {'LockedOut': True}, {'Dedicated': False}, {'SingleDC': False},
                       {'Threshold': 0}, {'Threshold': 26}, {'MaxBadPwdCount': 16}, {'Account': 'Administrator'},
                       {'TargetIP': '192.168.53.10'}, {'CheckedAt': '2020-01-01T00:00:00+00:00'}):
            with self.subTest(update=update):
                state = self.state()
                state.update(update)
                with self.assertRaises(ValueError):
                    self.validate(state)

    def test_single_use_budget_and_no_password_in_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            state_path = Path(tmp) / 'state.json'
            state = self.state()
            state_path.write_text(json.dumps(state))
            env = dict(TARGET_IP=state['TargetIP'], TARGET_USER=state['Account'], TARGET_DOMAIN=state['Domain'], LAB_LOG_DIR=tmp)
            fake_secret = 'synthetic-test-candidate-never-store'
            result = runner.subprocess.CompletedProcess([], 0, ('[-] ' + fake_secret + ' STATUS_LOGON_FAILURE').encode())
            argv = ['rdp_step.py', 'rdp-b1', str(state_path), 'offline-test']
            with patch.dict(os.environ, env), patch.object(sys, 'argv', argv), patch.object(runner.shutil, 'which', return_value='/mock/nxc'), patch.object(runner.secrets, 'token_urlsafe', return_value=fake_secret), patch.object(runner.subprocess, 'run', return_value=result) as send, patch('builtins.print') as output:
                runner.main()
                self.assertEqual(send.call_count, 1)
                with self.assertRaises(FileExistsError):
                    runner.main()
                state['StateId'] = 'b' * 32
                state_path.write_text(json.dumps(state))
                with self.assertRaises(ValueError):
                    runner.main()
                self.assertEqual(send.call_count, 1)
                self.assertNotIn(fake_secret, str(output.call_args_list))
            for path in Path(tmp).rglob('*'):
                if path.is_file():
                    self.assertNotIn(fake_secret, path.read_text())

    def test_timeout_consumes_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = self.state('B2')
            path = Path(tmp) / 'state.json'
            path.write_text(json.dumps(state))
            env = dict(TARGET_IP=state['TargetIP'], TARGET_USER=state['Account'], TARGET_DOMAIN=state['Domain'], LAB_LOG_DIR=tmp)
            with patch.dict(os.environ, env), patch.object(sys, 'argv', ['rdp_step.py', 'rdp-lockout', str(path), 'offline-timeout']), patch.object(runner.shutil, 'which', return_value='/mock/nxc'), patch.object(runner.subprocess, 'run', side_effect=runner.subprocess.TimeoutExpired('nxc', 30)), patch('builtins.print'):
                runner.main()
                with self.assertRaises(FileExistsError):
                    runner.main()
            summary = json.loads(next((Path(tmp) / 'rdp-steps').glob('result-*.json')).read_text())
            self.assertEqual(summary['outcome'], 'TIMEOUT_STOP_VERIFY_DC')

    def test_b2_session_cap_and_terminal_result(self):
        for terminal in (False, True):
            with self.subTest(terminal=terminal), tempfile.TemporaryDirectory() as tmp:
                state = self.state('B2')
                state['Threshold'] = 1
                path = Path(tmp) / 'state.json'
                env = dict(TARGET_IP=state['TargetIP'], TARGET_USER=state['Account'], TARGET_DOMAIN=state['Domain'], LAB_LOG_DIR=tmp)
                result = runner.subprocess.CompletedProcess([], 0, b'[+] unexpected authentication' if terminal else b'STATUS_LOGON_FAILURE')
                with patch.dict(os.environ, env), patch.object(sys, 'argv', ['rdp_step.py', 'rdp-lockout', str(path), 'offline-cap']), patch.object(runner.shutil, 'which', return_value='/mock/nxc'), patch.object(runner.subprocess, 'run', return_value=result) as send, patch('builtins.print'):
                    for i in range(1 if terminal else 2):
                        state['StateId'] = str(i + 1) * 32
                        path.write_text(json.dumps(state))
                        runner.main()
                    state['StateId'] = '9' * 32
                    path.write_text(json.dumps(state))
                    with self.assertRaises(ValueError):
                        runner.main()
                    self.assertEqual(send.call_count, 1 if terminal else 2)


if __name__ == '__main__':
    unittest.main()

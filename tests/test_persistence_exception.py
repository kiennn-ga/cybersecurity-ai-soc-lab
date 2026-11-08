"""Offline mutation checks for the narrow exception, not a Splunk evaluator."""
import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
QUERIES = ROOT / 'splunk-config/queries'
CANDIDATE = (QUERIES / 'persistence_candidate.spl').read_text(encoding='utf-8')
GUARD = next(line for line in CANDIDATE.splitlines() if line.startswith('| eval expected_edge_autolaunch='))
LITERALS = [json.loads(s) for s in re.findall(r'"(?:[^"\\]|\\.)*"', GUARD)]
EXPECTED_IMAGE, TARGET_PATTERN, EMPTY, EXPECTED_DETAILS = LITERALS
TARGET_RE = re.compile(TARGET_PATTERN)
TARGET = r'HKU\S-1-5-21-1-2-3-500\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\MicrosoftEdgeAutoLaunch_' + 'a' * 32


def excluded(event_code=13, image=EXPECTED_IMAGE, target=TARGET, details=EXPECTED_DETAILS):
    return (event_code == 13 and (image or '').lower() == EXPECTED_IMAGE
            and TARGET_RE.fullmatch((target or '').lower()) is not None
            and (details or '').lower() == EXPECTED_DETAILS)


class PersistenceExceptionTests(unittest.TestCase):
    def test_candidate_preserves_baseline(self):
        original = (QUERIES / 'persistence.spl').read_text(encoding='utf-8')
        retained = [line for line in CANDIDATE.splitlines()
                    if not line.startswith('| eval expected_edge_autolaunch=')
                    and line != '| where expected_edge_autolaunch=0']
        self.assertEqual(original.strip(), '\n'.join(retained).strip())
        self.assertIn('EventCode=13 AND ', GUARD)

    def test_comparison_uses_identical_exception(self):
        comparison = (QUERIES / 'persistence_regression_compare.spl').read_text(encoding='utf-8')
        guard = next(line for line in comparison.splitlines()
                     if line.startswith('| eval expected_edge_autolaunch='))
        self.assertEqual(GUARD, guard)

    def test_expected_shape_and_casing(self):
        self.assertTrue(excluded())
        self.assertTrue(excluded(image=EXPECTED_IMAGE.upper(), target=TARGET.upper(),
                                 details=EXPECTED_DETAILS.upper()))

    def test_modified_data_are_not_suppressed(self):
        variants = [
            dict(image=r'C:\Windows\Temp\msedge.exe'),
            dict(image=r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'),
            dict(image=EXPECTED_IMAGE + '.bak'),
            dict(target=TARGET.replace('HKU', 'HKLM', 1)),
            dict(target=TARGET.replace('\\Run\\', '\\RunOnce\\')),
            dict(target=TARGET[:-1]),
            dict(target=TARGET + 'a'),
            dict(target=TARGET[:-1] + 'g'),
            dict(target=TARGET + '.evil'),
            dict(target=TARGET.split('MicrosoftEdgeAutoLaunch_')[0] + 'LabT1547Marker'),
            dict(details=EXPECTED_DETAILS + ' --load-extension=C:\\Temp\\extension'),
            dict(details=EXPECTED_DETAILS + ' & calc.exe'),
            dict(details=EXPECTED_DETAILS.replace('--win-session-start', '')),
            dict(details=r'cmd.exe /c echo T1547.001 marker'),
            dict(details=None),
            dict(image=None),
            dict(target=None),
        ]
        for variant in variants:
            with self.subTest(variant=variant):
                self.assertFalse(excluded(**variant))

    def test_task_and_process_events_are_not_suppressed(self):
        for event_code in (1, 4698, 4702):
            with self.subTest(event_code=event_code):
                self.assertFalse(excluded(event_code=event_code))


if __name__ == '__main__':
    unittest.main()

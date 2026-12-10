import sys
import unittest
from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import run_week7_live_demo as live  # noqa: E402


class OutDirGuardTest(unittest.TestCase):
    """--out-dir keeps a demo recording away from the committed files; nothing outside .local/."""

    def run_cli(self, *args):
        with patch.object(sys, "argv", ["run_week7_live_demo.py", *args]), redirect_stderr(StringIO()) as err:
            code = live.main_cli()
        return code, err.getvalue()

    def test_outside_local_refused_before_any_splunk_call(self):
        with patch.object(live, "Reader", side_effect=AssertionError("Splunk must not be called")):
            for bad in ("evaluation/week7_demo/live", "docs", ".local/../docs"):
                code, err = self.run_cli("--out-dir", bad)
                self.assertEqual(code, 2, bad)
                self.assertIn("--out-dir must be inside .local/", err)

    def test_default_output_dir_unchanged(self):
        self.assertEqual(live.OUTPUT_DIR, ROOT / "evaluation" / "week7_demo" / "live")


if __name__ == "__main__":
    unittest.main()

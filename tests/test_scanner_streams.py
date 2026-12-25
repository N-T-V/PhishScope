import sys
import unittest
from unittest.mock import patch

from mailevidence.attachments import run_tool


class ScannerStreams(unittest.TestCase):
    def simulate(self, stdout, stderr):
        code = f"import sys; sys.stderr.write({stderr!r}); sys.stdout.write({stdout!r})"
        with patch("mailevidence.attachments.shutil.which", return_value=sys.executable):
            result = run_tool("fixture", ["-c", code])
        self.assertEqual(result["exit_code"], 0)
        self.assertEqual(result["output"], stdout)
        self.assertEqual(result.get("diagnostics"), stderr)
        return result

    def test_qr(self):
        self.simulate("https://example.com/\n", "Name Error org.linuxtv.Zbar")

    def test_ocr(self):
        self.simulate("ACCOUNT\n", "Estimating resolution as 405")

    def test_warning_only(self):
        self.simulate("", "warning without a match")

"""Synthetic checks for the CI log boundary."""
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory


class ReportTest(unittest.TestCase):
    def render(self, document):
        with TemporaryDirectory() as folder:
            report = Path(folder) / "sample.json"
            report.write_text(document)
            return subprocess.run(
                [sys.executable, "-I", str(Path(__file__).with_name("secret_locations.py")), str(report)],
                capture_output=True, text=True, check=False, timeout=10,
            )

    def test_only_location_identifiers(self):
        result = self.render(r'''[{"File":"./tests/a\n::notice::hidden","StartLine":42,
            "Match":"hidden","Secret":"hidden","RuleID":"hidden","Author":"hidden"}]''')
        digest = hashlib.sha256(b"tests/a\n::notice::hidden").hexdigest()[:20]
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, f"Secret scan location tests path-sha256={digest} line=42\n")
        self.assertEqual(result.stderr, "")

    def test_no_raw_parse_errors_or_untrusted_line_numbers(self):
        for text in ('hidden', '[]', '[{"File":"x","StartLine":"::notice::hidden"}]', '[{"File":"x","StartLine":true}]'):
            result = self.render(text)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")
            self.assertEqual(result.stderr, "Secret scan location report unavailable\n")


if __name__ == "__main__":
    unittest.main()

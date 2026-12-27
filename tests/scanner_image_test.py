"""Keep the isolated OSS Scanner build on a digest-pinned Ubuntu LTS base."""
from pathlib import Path
import re
import unittest


def check_base(source):
    stages = [line.strip() for line in source.splitlines() if re.match(r"^\s*FROM\s", line, re.I)]
    return len(stages) == 1 and re.fullmatch(r"FROM ubuntu:24\.04@sha256:[a-f0-9]{64}", stages[0]) is not None


class ScannerImageTests(unittest.TestCase):
    def test_reviewed_image_reference(self):
        path = Path(__file__).resolve().parents[1] / ".oss-scanner" / "Dockerfile"
        self.assertTrue(check_base(path.read_text(encoding="utf-8")))

    def test_reject_floating_malformed_and_extra_stages(self):
        tag = "FROM ubuntu:24.04"
        pinned = tag + "@sha256:" + "a" * 64
        self.assertTrue(check_base(pinned))
        for source in (tag, pinned[:-1], pinned + "0", pinned + "\n  from ubuntu:latest", "# " + pinned):
            with self.subTest(source=source):
                self.assertFalse(check_base(source))


if __name__ == "__main__":
    unittest.main()

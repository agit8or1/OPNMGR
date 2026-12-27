"""Exercise the installer with an isolated PATH, destination and synthetic downloads."""
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/install_snyk.sh"
FIXTURE = b"test-only Snyk binary\n"


class InstallerTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.bin = self.root / "tools"
        self.bin.mkdir()
        self.target = self.root / "snyk"
        self.target.write_bytes(b"original")
        for cmd in ("mktemp", "sha256sum", "mv", "chmod", "rm"):
            (self.bin / cmd).symlink_to(shutil.which(cmd))
        self.stub("uname", 'echo "$TEST_ARCH"')
        self.stub("apt-get", 'echo attempted > "$TEST_DIR/apt"; exit 1')
        self.stub("curl", """
            echo "$*" > "$TEST_DIR/args"
            while [ "$1" != "--output" ]; do shift; done
            printf '%s\\n' "$TEST_DATA" > "$2"
            exit "$TEST_STATUS"
        """)
        self.stub("node", "exit 1")
        self.stub("npm", "exit 1")
        source = SCRIPT.read_text()
        self.assertIn("readonly bindir=/usr/local/bin", source)
        self.assertEqual(len(set(re.findall(r"digest=([0-9a-f]{64})", source))), 2)
        self.assertNotIn("npm install", source)
        self.assertNotIn("/tmp/snyk_install.log", source)
        # Real checksum verification, but only the fixture can match.
        source = re.sub(r"^export PATH=.*$", 'export PATH="$TEST_DIR/tools"', source, flags=re.M)
        source = source.replace("readonly bindir=/usr/local/bin", 'readonly bindir="$TEST_DIR"')
        self.assertNotIn("/usr/local/bin", source)
        self.script = re.sub(r"digest=[0-9a-f]{64}", "digest=" + hashlib.sha256(FIXTURE).hexdigest(), source)

    def stub(self, cmd, code):
        path = self.bin / cmd
        path.write_text("#!/bin/sh\nset -eu\n" + code + "\n")
        path.chmod(0o700)

    def install(self, arch="x86_64", data=FIXTURE, status=0):
        env = dict(TEST_DIR=str(self.root), TEST_ARCH=arch, TEST_DATA=data.decode().strip(), TEST_STATUS=str(status))
        result = subprocess.run(["/bin/bash", "-s"], input=self.script, text=True, capture_output=True, env=env, timeout=10)
        self.assertEqual(list(self.root.glob(".opnmgr-snyk.*")), [])
        return result.returncode

    def test_verified_architectures_and_tls(self):
        for arch, asset in [("x86_64", "snyk-linux"), ("aarch64", "snyk-linux-arm64")]:
            self.assertEqual(self.install(arch), 0)
            args = (self.root / "args").read_text().strip()
            self.assertIn("--proto =https --proto-redir =https", args)
            self.assertRegex(args, r"https://github\.com/snyk/cli/releases/download/v\d+\.\d+\.\d+/" + asset + "$")
            self.assertEqual(self.target.read_bytes(), FIXTURE)
            self.assertEqual(self.target.stat().st_mode & 0o777, 0o755)

    def test_unsupported_architecture_stops_before_download(self):
        self.assertNotEqual(self.install("unknown"), 0)
        self.assertFalse((self.root / "args").exists())
        self.assertEqual(self.target.read_bytes(), b"original")

    def test_bad_digest_and_failed_download_preserve_installed_cli(self):
        (self.bin / "npm").unlink()
        self.assertNotEqual(self.install(data=b"wrong"), 0)
        self.assertNotEqual(self.install(status=22), 0)
        self.assertFalse((self.root / "apt").exists())
        self.assertEqual(self.target.read_bytes(), b"original")

    def test_package_failure_preserves_installed_cli(self):
        (self.bin / "node").unlink()
        self.assertNotEqual(self.install(), 0)
        self.assertTrue((self.root / "apt").exists())
        self.assertEqual(self.target.read_bytes(), b"original")

    def test_replacement_does_not_follow_existing_symlink(self):
        other = self.root / "other"
        self.target.rename(other)
        self.target.symlink_to(other)
        self.assertEqual(self.install(), 0)
        self.assertFalse(self.target.is_symlink())
        self.assertEqual(other.read_bytes(), b"original")


if __name__ == "__main__":
    unittest.main()

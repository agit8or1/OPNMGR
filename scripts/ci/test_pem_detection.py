"""Verify the locked scanner distinguishes PHP formatters from synthetic PEM bodies."""
import hashlib
import subprocess
import sys
from pathlib import Path

# Hash the complete reviewed rows before using them as test inputs. A changed
# dependency must be reviewed again. Never echo the input or scanner output.
CASES = (
    ('vendor/phpseclib/phpseclib/phpseclib/Crypt/Common/Formats/Keys/OpenSSH.php', 222, 224, '9a65eea30c84c49229083dd0ce9f45112d883139e9ddf4f891af35e6b8fe72f3'),
    ('vendor/phpseclib/phpseclib/phpseclib/Crypt/Common/Formats/Keys/PKCS8.php', 662, 664, '734dfdc243c21f8884684a408117e54fc0f6762c4f237b9ba623a48988e3bd3e'),
    ('vendor/onelogin/php-saml/src/Saml2/Utils.php', 264, 266, 'fe0f812fa183a38618bd0e14af536793ecf6ea37b054daa132bbe3c4eeeaf4c1'),
    ('vendor/onelogin/php-saml/src/Saml2/Utils.php', 267, 271, 'e14f8b1b4fdc7b12a125abc9bf76e760a1bcd2a808c83a06d61f818400dd1fb9'),
)


def verify(scanner, source, expected):
    result = subprocess.run(
        [scanner, "stdin", "--config", ".gitleaks.toml", "--redact=100", "--no-banner", "--exit-code", "23"],
        input=source.encode(), capture_output=True, timeout=20, check=False,
    )
    if result.returncode != expected:
        raise SystemExit(f"Unexpected scanner status {result.returncode}, expected {expected}")


if __name__ == "__main__":
    for path, start, end, digest in CASES:
        rows = Path(path).read_text(encoding="utf-8").splitlines()
        snippet = "\n".join(rows[start - 1:end])
        if hashlib.sha256(snippet.encode()).hexdigest() != digest:
            raise SystemExit("Dependency source changed. Recheck the reviewed lines.")
        verify(sys.argv[1], snippet + "\n", 0)
        # Change the body immediately after the first delimiter, retaining both outer lines.
        marker = "PRIVATE KEY" + "-" * 5
        prefix, found, suffix = snippet.partition(marker)
        if not found:
            raise SystemExit("Missing boundary in scanner fixture")
        verify(sys.argv[1], prefix + found + "A" * 100 + suffix + "\n", 23)
    print("All four exact PHP fragments distinguished from injected synthetic material.")

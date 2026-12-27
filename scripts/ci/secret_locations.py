"""Print only stable location identifiers, never values, paths or report text."""
import hashlib
import json
import sys
from pathlib import Path


def location(row):
    path = row["File"].removeprefix("./")
    line = row["StartLine"]
    if not path or type(line) is not int or not 1 <= line <= 2**31 - 1:
        raise ValueError
    scope = next((p for p in ("vendor", "node_modules", "tests") if path.startswith(p + "/")), "other")
    # Reproduce locally with SHA-256 over the UTF-8 repository-relative path, no newline.
    digest = hashlib.sha256(path.encode()).hexdigest()[:20]
    return f"Secret scan location {scope} path-sha256={digest} line={line}"


def main():
    try:
        rows = json.loads(Path(sys.argv[1]).read_bytes())
        if not isinstance(rows, list) or not rows:
            raise ValueError
        for row in rows[:50]:
            print(location(row))
    except (OSError, ValueError, TypeError, AttributeError, KeyError, IndexError, RecursionError):
        # Even a parser error can include raw input. Keep that out of Actions logs.
        print("Secret scan location report unavailable", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

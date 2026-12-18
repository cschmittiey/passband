"""Check uniqueness of SQLx's numeric versions in the forward-only Hub tree."""

import argparse
from collections import defaultdict
from pathlib import Path
import re
import sys


MIGRATIONS = Path(__file__).resolve().parents[1] / "crates/passband-hub/migrations"


def check(directory):
    versions = defaultdict(list)
    errors = []
    for path in sorted(directory.iterdir()):
        if not path.name.endswith(".sql") or not path.is_file():
            continue
        prefix, separator, _ = path.name.partition("_")
        if not separator or not re.fullmatch(r"[+]?[0-9]+", prefix):
            errors.append(f"Invalid Hub migration name: {path.name}")
            continue
        digits = prefix.lstrip("+").lstrip("0")
        if not digits or len(digits) > 19 or int(digits) > (1 << 63) - 1:
            errors.append(f"Invalid Hub migration version: {path.name}")
            continue
        versions[int(digits)].append(path.name)
    if not versions and not errors:
        errors.append(f"No Hub SQL migrations found in {directory}")
    for version, names in sorted(versions.items()):
        if len(names) > 1:
            errors.append(f"Duplicate Hub migration version {version}: {', '.join(names)}")
    return errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, nargs="?", default=MIGRATIONS)
    args = parser.parse_args()
    try:
        errors = check(args.directory)
    except OSError as error:
        errors = [f"Cannot read Hub migrations: {error}"]
    for error in errors:
        print(error, file=sys.stderr)
    if errors:
        return 1
    print("Hub migration versions are unique.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""Reproduce published summary fields from the archived raw measurement files."""

import csv
import gzip
from math import isclose
from pathlib import Path
import shutil
import sys

from pqlab import analyze, primitives


def rows(path):
    with path.open(newline="") as stream:
        return list(csv.DictReader(stream))


def same_value(a, b):
    try:
        left, right = float(a), float(b)
    except ValueError:
        return a == b
    return isclose(left, right, rel_tol=1e-12, abs_tol=1e-12)


def regenerate(version, root, analyzer):
    archive = Path("docs/data") / version
    target = root / f"{version.replace('/', '-')}-archive"
    target.mkdir()
    with gzip.open(archive / "raw.csv.gz", "rb") as raw, (target / "raw.csv").open("wb") as out:
        shutil.copyfileobj(raw, out)
    shutil.copyfile(archive / "metadata.json", target / "metadata.json")
    analyzer(target)
    archived_summary = archive / "summary.csv"
    if not archived_summary.exists():
        return
    expected, regenerated = rows(archived_summary), rows(target / "summary.csv")
    if len(expected) != len(regenerated):
        raise ValueError(f"Summary row count does not reproduce for {version}")
    for index, (before, after) in enumerate(zip(expected, regenerated, strict=True), 1):
        if any(key not in after or not same_value(value, after[key])
               for key, value in before.items()):
            raise ValueError(f"Summary field does not reproduce for {version} at row {index}")


def main():
    root = Path(sys.argv[1])
    regenerate("v0.1", root, analyze.analyze)
    regenerate("v0.3", root, primitives.analyze)
    regenerate("v0.4", root, primitives.analyze)
    for arch in ("x86-64", "ARM64"):
        for suite in ("primitives", "signatures"):
            regenerate(f"replication/{arch}/{suite}", root, primitives.analyze)


if __name__ == "__main__":
    main()

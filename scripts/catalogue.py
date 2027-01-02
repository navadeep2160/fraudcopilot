"""Import human-supplied corpus metadata without fetching executable samples."""

import argparse
import csv
from datetime import datetime
import json
from pathlib import Path
import re


def import_records(provider, source, destination):
    if provider not in ("androzoo", "malwarebazaar"):
        raise ValueError("Unknown catalogue")
    with source.open(newline="") as stream:
        items = list(csv.DictReader(stream))
    unique = {}
    for r in items:
        sha = r["sha256"].lower()
        date = datetime.fromisoformat(r["collection_date"])
        if (
            not re.fullmatch("[0-9a-f]{64}", sha)
            or date.tzinfo is None
            or not r["source"].strip()
        ):
            raise ValueError("Invalid provenance row")
        entry = {
            "provider": provider,
            "sha256": sha,
            "collection_date": date.isoformat(),
            "tag": r.get("tag", ""),
            "source": r["source"],
        }
        if sha in unique and unique[sha] != entry:
            raise ValueError("Conflicting metadata for the same file")
        unique[sha] = entry
    destination.write_text(
        json.dumps([unique[k] for k in sorted(unique)], indent=2) + "\n"
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("provider", choices=("androzoo", "malwarebazaar"))
    p.add_argument("csv", type=Path)
    p.add_argument("output", type=Path)
    args = p.parse_args()
    import_records(args.provider, args.csv, args.output)

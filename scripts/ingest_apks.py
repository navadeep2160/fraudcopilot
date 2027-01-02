import argparse
from pathlib import Path
from fraudcopilot.eval.ingest import ingest

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Inventory supplied APKs with independently provided labels and dates"
    )
    for field in ("folder", "provenance", "output"):
        parser.add_argument(field, type=Path)
    args = parser.parse_args()
    ingest(args.folder, args.provenance, args.output)

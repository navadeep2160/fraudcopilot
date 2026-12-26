import argparse
import csv
import json
from pathlib import Path
import numpy as np
from fraudcopilot.features import definitions, extract_vector, project, spec_hash
from hashlib import file_digest


def parity(path):
    matches = []
    with path.open(newline="") as f:
        for row in csv.DictReader(f):
            apk = path.parent / row["path"]
            with apk.open("rb") as stream:
                if file_digest(stream, "sha256").hexdigest() != row["sha256"]:
                    raise ValueError("APK and reference row do not match")
            matches.append(extract_vector(apk) == project(row))
    if not matches:
        raise ValueError("Empty paired inventory")
    return dict(
        zip([e["name"] for e in definitions()], np.mean(matches, axis=0).tolist())
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("paired_csv", type=Path)
    p.add_argument("--threshold", type=float, default=1.0)
    a = p.parse_args()
    rates = parity(a.paired_csv)
    print(json.dumps({"spec": spec_hash(), "rates": rates}, indent=2))
    raise SystemExit(int(min(rates.values()) < a.threshold))

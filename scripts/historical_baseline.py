"""Fixed historical benchmark, using the original training partition only."""

import argparse
import csv
import hashlib
import io
import json
import zipfile
from pathlib import Path
from sklearn.linear_model import LogisticRegression
from fraudcopilot.features import definitions, spec_hash

EXPECTED = "affc0a17a9536e47c8e29335193f14aa2dad94d00ababf25f561fc71414e6cd5"


def train(archive, output):
    if hashlib.sha256(archive.read_bytes()).hexdigest() != EXPECTED:
        raise ValueError("Unexpected TUANDROMD archive")
    with Path("data/demo/historical_partition.csv").open() as stream:
        indices = {
            int(r["csv_data_row"])
            for r in csv.DictReader(stream)
            if r["partition"] == "fit"
        }
    names = [f["name"] for f in definitions()]
    samples = set()
    with zipfile.ZipFile(archive) as zipped, zipped.open("TUANDROMD.csv") as raw:
        for i, r in enumerate(csv.DictReader(io.TextIOWrapper(raw)), 1):
            if i in indices and r["Label"].strip().lower() in ("0", "1"):
                samples.add(
                    (
                        tuple(int(float(r[k])) for k in names),
                        r["Label"].strip().lower() == "1",
                    )
                )
    x, y = zip(*sorted(samples))
    model = LogisticRegression(C=1, random_state=17, max_iter=2000).fit(x, y)
    result = {
        "scope": "historical malware training profiles only",
        "profile_count": len(samples),
        "data_sha256": EXPECTED,
        "partition_sha256": hashlib.sha256(
            Path("data/demo/historical_partition.csv").read_bytes()
        ).hexdigest(),
        "feature_spec_sha256": spec_hash(),
        "intercept": float(model.intercept_[0]),
        "weights": model.coef_[0].tolist(),
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    return result


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("archive", type=Path)
    p.add_argument("output", type=Path)
    a = p.parse_args()
    train(a.archive, a.output)

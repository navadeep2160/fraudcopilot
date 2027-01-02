"""Classify dated engine-count observations and bind field claims to reviewed provenance."""
import csv
from hashlib import sha256
import json
from pathlib import Path
from .cohorts import DIGEST, instant


def scan_label(positives, engines):
    if type(engines) is not int or type(positives) is not int or not 0 <= positives <= engines or engines < 4:
        raise ValueError("Invalid scan counts or insufficient engine coverage")
    return "1" if positives >= 4 else "0" if positives == 0 else "rescan"


def prepare(source, output):
    with source.open(newline="") as f:
        reader = csv.DictReader(f)
        required = {"sha256", "positives", "engines", "scan_time", "scan_source", "family", "campaign"}
        if not required <= set(reader.fieldnames or []):
            raise ValueError("Incomplete engine scan header")
        rows = list(reader)
    seen = set()
    if not rows:
        raise ValueError("Empty scan register")
    for r in rows:
        if not DIGEST.fullmatch(r["sha256"]) or r["sha256"] in seen or not r["scan_source"].strip():
            raise ValueError("Missing provenance or duplicate digest")
        seen.add(r["sha256"])
        instant(r["scan_time"])
        label = scan_label(int(r["positives"]), int(r["engines"]))
        if r.get("label") and r["label"] != label:
            raise ValueError("Supplied label conflicts with scan")
        r.update(label=label, label_source="engine consensus: " + r["scan_source"])
    with output.open("x", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(sorted(rows, key=lambda x: x["sha256"]))


def verify_field_register(predictions, register):
    record = json.loads(Path(register).read_text())
    if record.get("population") != "independently_adjudicated_field" or not all(
        isinstance(record.get(k), str) and record[k].strip() for k in ("reviewer", "label_protocol", "study_id")
    ):
        raise ValueError("Field evaluation requires reviewed field provenance")
    instant(record["frozen_at"])
    if not DIGEST.fullmatch(record["model_sha256"]) or record["predictions_sha256"] != sha256(predictions.read_bytes()).hexdigest():
        raise ValueError("Frozen field inputs do not match the register")
    with predictions.open(newline="") as f:
        rows = list(csv.DictReader(f))
    if not rows or any(r.get("population") != record["population"] or r.get("model_sha256") != record["model_sha256"] for r in rows):
        raise ValueError("Prediction population or model differs from register")
    return record


if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser(description="Preserve uncertain scan labels for later rescan")
    p.add_argument("input", type=Path)
    p.add_argument("output", type=Path)
    a = p.parse_args()
    prepare(a.input, a.output)

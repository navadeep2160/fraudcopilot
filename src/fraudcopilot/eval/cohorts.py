"""Validate labelled inventories before using any measurements."""

import csv
import re
from datetime import datetime, timezone
from pathlib import Path

FIELDS = "sha256 path label label_source first_seen_date collection_date family campaign signer_sha256 package source license_note".split()
DIGEST = re.compile(r"[a-f0-9]{64}")
SPLITS = ("fit", "calibration", "test")


def instant(value):
    stamp = datetime.fromisoformat(value)
    if stamp.tzinfo is None:
        raise ValueError("Timestamp requires timezone")
    return stamp.astimezone(timezone.utc)


def load(path):
    with Path(path).open(newline="") as stream:
        reader = csv.DictReader(stream)
        if set(FIELDS) - set(reader.fieldnames or []):
            raise ValueError("Incomplete manifest header")
        return list(reader)


def validate(rows, holdout="time"):
    if holdout not in ("time", "family", "campaign"):
        raise ValueError("Unknown holdout")
    hashes: set[str] = set()
    owners: dict[tuple, str] = {}
    times: dict[str, list[tuple[datetime, datetime]]] = {k: [] for k in SPLITS}
    for row in rows:
        if any(
            not str(row.get(k, "")).strip()
            for k in FIELDS
            if k not in ("family", "campaign", "signer_sha256")
        ):
            raise ValueError("Missing required metadata")
        sha, split, signer = row["sha256"], row["split"], row["signer_sha256"]
        if not DIGEST.fullmatch(sha) or sha in hashes or split not in SPLITS:
            raise ValueError("Duplicate, invalid digest or invalid split")
        if signer and not DIGEST.fullmatch(signer):
            raise ValueError("Invalid signer digest")
        hashes.add(sha)
        seen, collected = (
            instant(row["first_seen_date"]),
            instant(row["collection_date"]),
        )
        if collected < seen or str(row["label"]) not in ("0", "1"):
            raise ValueError("Invalid dates or label")
        times[split].append((seen, collected))
        if (
            holdout in ("family", "campaign")
            and str(row["label"]) == "1"
            and not row.get(holdout)
        ):
            raise ValueError("Missing positive holdout group")
        groups = [("package", row["package"]), ("campaign", row.get("campaign"))]
        if holdout == "family":
            groups.append(("family", row.get("family")))
        if signer and row.get("feature_sha256"):
            groups.append(("signed-vector", (signer, row["feature_sha256"])))
        for group in groups:
            if group[1] and owners.setdefault(group, split) != split:
                raise ValueError(f"Related records cross splits: {group[0]}")
    if not all(times.values()):
        raise ValueError("Need fit, calibration and test partitions")
    for left, right in zip(SPLITS, SPLITS[1:]):
        if max(collected for _, collected in times[left]) >= min(
            seen for seen, _ in times[right]
        ):
            raise ValueError("Temporal leakage between partitions")
    return rows


def assign(rows, fit_end, calibration_end, holdout="time"):
    a, b = instant(fit_end), instant(calibration_end)
    if a >= b:
        raise ValueError("Cutoffs must increase")
    out = []
    for row in rows:
        t = instant(row["first_seen_date"])
        out.append(
            dict(row, split="fit" if t < a else "calibration" if t < b else "test")
        )
    return validate(out, holdout)

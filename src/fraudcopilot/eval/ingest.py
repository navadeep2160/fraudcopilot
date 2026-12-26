"""Build an inventory of operator-supplied APKs without running them."""

import csv
import tempfile
from pathlib import Path
from ..apk.intake import intake
from ..apk.extract import extract
from ..evidence import EvidenceStore
from ..re.signature import verify
from .cohorts import FIELDS, instant


def ingest(folder, provenance, output):
    with provenance.open(newline="") as stream:
        supplied = list(csv.DictReader(stream))
    by_hash = {r["sha256"]: r for r in supplied}
    if len(by_hash) != len(supplied):
        raise ValueError("Duplicate provenance record")
    inventory = {}
    for path in sorted(folder.rglob("*.apk")):
        if path.is_symlink() or not path.resolve().is_relative_to(folder.resolve()):
            raise ValueError("Path escapes collection")
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore()
            item = intake(path, store, tmp)
            if not item.ok:
                raise ValueError(f"Invalid or unreadable input: {path.name}")
            if item.sha256 in inventory:
                continue
            row = dict(by_hash[item.sha256])
            if row["label"] not in ("0", "1") or any(
                not row.get(k) for k in ("source", "license_note", "label_source")
            ):
                raise ValueError("Incomplete labelled provenance")
            if instant(row["collection_date"]) < instant(row["first_seen_date"]):
                raise ValueError("Invalid collection dates")
            features = extract(item.quarantine_path, store)
            if not features.get("parsed"):
                raise ValueError("Manifest could not be read")
            signers = verify(item.quarantine_path, store)["signers"]
            inventory[item.sha256] = dict(
                row,
                path=str(path.relative_to(folder)),
                package=features["package"],
                signer_sha256=signers[0] if len(signers) == 1 else "",
            )
    if not inventory or inventory.keys() != by_hash.keys():
        raise ValueError("Input and provenance digests differ")
    with tempfile.NamedTemporaryFile(
        "w", dir=output.parent, delete=False, newline=""
    ) as stream:
        writer = csv.DictWriter(
            stream, fieldnames=FIELDS, extrasaction="ignore", restval=""
        )
        writer.writeheader()
        writer.writerows(inventory[k] for k in sorted(inventory))
        temp = Path(stream.name)
    temp.replace(output)

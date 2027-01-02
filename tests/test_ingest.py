import base64
import csv
import hashlib
from pathlib import Path
from fraudcopilot.eval.ingest import ingest


def test_duplicate_files_share_inventory_row(tmp_path):
    raw = base64.b64decode(Path("tests/fixtures/inventory.b64").read_text())
    for name in ["one.apk", "two.apk"]:
        (tmp_path / name).write_bytes(raw)
    meta = tmp_path / "labels.csv"
    meta.write_text(
        "sha256,label,label_source,source,license_note,first_seen_date,collection_date\n"
        + hashlib.sha256(raw).hexdigest()
        + ",0,fixture,team,authored,2020-01-01T00:00:00Z,2020-01-02T00:00:00Z\n"
    )
    out = tmp_path / "inventory.csv"
    ingest(tmp_path, meta, out)
    with out.open() as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == 1 and rows[0]["package"]

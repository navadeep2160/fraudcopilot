import csv
from datetime import datetime, timedelta, timezone
import hashlib
from fraudcopilot.features import definitions
from fraudcopilot.train.comparison import train


def test_model_registry_from_dated_fixture_only(tmp_path):
    manifest = tmp_path / "fixture.csv"
    rows = []
    for i in range(64):
        digest = hashlib.sha256(str(i).encode()).hexdigest()
        date = (
            datetime(2020, 1, 1, tzinfo=timezone.utc) + timedelta(days=i)
        ).isoformat()
        row = dict(
            sha256=digest,
            path=str(i),
            label=i % 2,
            label_source="authored fixture",
            first_seen_date=date,
            collection_date=date,
            family=str(i),
            campaign=str(i),
            signer_sha256="",
            package=str(i),
            source="unit test",
            license_note="authored",
            split="fit" if i < 32 else "calibration" if i < 56 else "test",
        )
        row.update({f["name"]: (i >> (j % 6)) & 1 for j, f in enumerate(definitions())})
        rows.append(row)
    with manifest.open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    result = train(manifest, tmp_path / "weights")
    assert result["test_metrics"]["n"] == 8
    assert all(len(v) == 5 for v in result["selection_ap"].values())
    assert result["feature_spec_sha256"] and result["model_sha256"]

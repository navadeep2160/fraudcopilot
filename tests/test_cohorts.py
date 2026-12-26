import hashlib
import pytest
from fraudcopilot.eval.cohorts import validate
from fraudcopilot.eval.metrics import evaluate, mcnemar, grouped_bootstrap


def records():
    rows = []
    for i, split in enumerate(("fit", "calibration", "test")):
        for label in ("0", "1"):
            uid = f"{i}-{label}"
            date = f"202{i}-05-05T00:00:00Z"
            rows.append(
                dict(
                    sha256=hashlib.sha256(uid.encode()).hexdigest(),
                    path=uid,
                    label=label,
                    label_source="fixture",
                    first_seen_date=date,
                    collection_date=date,
                    family=uid,
                    campaign=uid,
                    signer_sha256="a" * 64,
                    package=uid,
                    source="authored",
                    license_note="test",
                    split=split,
                    feature_sha256=hashlib.sha256(("f" + uid).encode()).hexdigest(),
                    outcome="cleared",
                    probability=0.21,
                )
            )
    return rows


@pytest.mark.parametrize(
    "key",
    ["sha256", "package", "campaign", "family", "feature_sha256", "first_seen_date"],
)
def test_leakage_is_rejected(key):
    rows = records()
    rows[-1][key] = rows[1][key]
    with pytest.raises(ValueError):
        validate(rows, "family")


def test_clean_and_deterministic():
    rows = validate(records(), "family")
    assert evaluate(rows)["balanced_policy_recall"] == 0.5
    assert grouped_bootstrap(rows, "package", repeats=20) == grouped_bootstrap(
        rows, "package", repeats=20
    )
    assert mcnemar([1, 0], [0, 1]) == 1

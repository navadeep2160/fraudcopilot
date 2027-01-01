import json

import pytest

from fraudcopilot.evidence import EvidenceStore
from fraudcopilot.fusion import fuse
from fraudcopilot.llm import read_tool
from fraudcopilot.re.identity import check
from fraudcopilot.shield.learned import upi_features
from fraudcopilot.shield.rbi import assess_case
from fraudcopilot.shield.report import build


@pytest.mark.parametrize(
    "points,expected",
    [(0, "Low-indicators"), (8, "Warning signs"), (40, "Medium"), (90, "High")],
)
def test_coverage_does_not_hide_observed_risk(points, expected):
    store = EvidenceStore()
    store.add("rule", "rule_hit", "local check", points=points)
    store.add("rule", "coverage_gap", "remote ownership", location="issuer")
    risk = fuse(store).to_dict()
    assert risk["verdict"] == expected
    assert risk["coverage_status"] == "partial" and risk["outcome"] == "escalated"


def test_unreadable_and_partial_mixed_qr():
    assert build("qr", {"codes": []})["risk"]["verdict"] == "Needs Verification"
    assert (
        build("qr", {"codes": [{"result": {"status": "NOT_CHECKED"}}]})["risk"][
            "verdict"
        ]
        == "Needs Verification"
    )


def test_live_cfg_has_no_full_register_definitions():
    methods = {
        "m": {"cfg": [{"offset": 0, "successors": []}], "instructions": [{"offset": 0}]}
    }
    assert "unavailable" in read_tool("backward_slice", "m", 0, methods)["status"]


def test_prior_direction_dates_and_categories():
    for bank in [
        "small_finance",
        "payments",
        "urban_cooperative",
        "rural_cooperative",
        "regional_rural",
    ]:
        case = dict(
            bank_type=bank,
            transaction_date="2026-12-31",
            classification="third_party_breach",
            working_days_after_alert=3,
        )
        r = assess_case(case)
        assert (
            r["clauses"]
            and "Zero-liability" in r["observations"][0]
            and r["primary_source"]
        )
        assert assess_case(dict(case, transaction_date="2010-01-01"))["unknown"]
    assert assess_case(dict(bank_type="local_area", transaction_date="2026-12-31"))[
        "unknown"
    ]


def test_registered_key_rotation_and_missing_certificate(tmp_path):
    path = tmp_path / "store.json"
    path.write_text(
        json.dumps(
            {"banks": {"SBI": [{"package": "x", "sha256": k} for k in ("aa", "bb")]}}
        )
    )
    item = dict(app_name="SBI", package="x", certificates=[{"sha256": "BB"}])
    assert check(item, path)[0]["supports"] == "identity_verified"
    assert check(dict(item, certificates=[]), path)[0]["points"] == 0


def test_upi_feature_vector_excludes_payee_identity():
    assert upi_features("upi://pay?pa=a@b&am=12") == upi_features(
        "upi://pay?pa=other@bank&am=12"
    )
    with pytest.raises(ValueError):
        upi_features("upi://pay?pa=x@y&am=nan")

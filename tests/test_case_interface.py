import pytest
from fraudcopilot.cases.interface import evaluate


def test_offer_generates_inspectable_evidence():
    case = evaluate({"kind": "offer", "value": "Pay a registration fee now"})
    assert case["risk"]["drivers"]
    assert case["risk"]["outcome"] == "escalated"
    assert any("listing characters" in e["location"] for e in case["evidence"])
    with pytest.raises((ValueError, KeyError)):
        evaluate({"kind": "apk", "value": "/etc/passwd"})

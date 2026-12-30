import json
from urllib.parse import urlsplit

import pytest
from fraudcopilot.shield import message, official, qr, urlcheck


def codes(result):
    return {finding["code"] for finding in result["findings"]}


@pytest.mark.parametrize("url,expected",[
    ("https://sbi.bank.in/service","official"),
    ("https://sbi.bank.in.example.invalid/","brand"),
    ("https://hdfcc.example.invalid/","lookalike"),
    ("https://раypal.example.invalid/","mixed_script"),
    ("https://sbi.bank.in@example.invalid/","userinfo"),
])
def test_observed_host_features(url, expected):
    assert expected in codes(urlcheck.check(url))
    if expected != "official":
        assert "official" not in codes(urlcheck.check(url))


def test_registry_checks_normal_routes_without_fetch(monkeypatch):
    import socket
    monkeypatch.setattr(socket,"create_connection",lambda *a,**k: pytest.fail("unexpected network access"))
    real = message.check("SBI: see https://sbi.bank.in/")
    assert "brand_link_mismatch" not in codes(real)
    spoof = message.check("एसबीआई: OTP भेजें https://billing.example.invalid/")
    f = next(f for f in spoof["findings"] if f["code"]=="brand_link_mismatch")
    assert f["source"].startswith("https://www.rbi.org.in/") and f["policy_source"]==official.BANK_CIRCULAR
    assert "otp_request" in codes(spoof)
    assert "otp_request" in codes(message.check("మీ OTP పంపండి"))
    assert "otp_request" not in codes(message.check("अपना OTP मत भेजें"))
    assert "otp_request" not in codes(message.check("OTP పంపవద్దు"))
    assert "official" in codes(qr.classify("https://npci.org.in/"))


def test_directory_explicit_provenance():
    data=json.loads(official.DIRECTORY.read_text())["organisations"]
    assert all(r["source"].startswith("https://") and r["verified"] and r["method"] for r in data.values())
    assert all(r["signer_sha256"] is None and r["reviewer"] is None for r in data.values())

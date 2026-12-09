from fraudcopilot.shield import message

def run(t, tmp="none.json"): return message.check(t, tmp)
def codes(r): return {f["code"] for f in r["findings"]}

# Messages below are synthetic examples written for testing, not real data.
GENUINE = [
    "Rs 500.00 debited from A/c XX1234 on 09-12-26 to UPI Ref 123456. Not you? Call your bank helpline. Do not share OTP with anyone.",
    "Your OTP is 482913. Do not share it with anyone. Never share your OTP, even with bank staff.",
    "Rs 2,000.00 credited to A/c XX1234 on 09-12-26. Avl Bal Rs 15,230.50.",
    "Your order has been shipped and will arrive tomorrow.",
]
SCAMS = {
    "otp": ("Sir your account will be blocked today. Share your OTP to verify.", "otp_request"),
    "apk": ("Dear customer, download your bank rewards app: http://rewards-bank.example.xyz/app.apk", "apk_link"),
    "remote": ("Please install AnyDesk and tell us the code so we can fix your refund", "remote_access"),
    "arrest": ("This is CBI. A parcel in your name has a drugs case. Digital arrest in 2 hours.", "authority_threat"),
}

def test_genuine_alerts_have_no_warnings():
    for t in GENUINE:
        r = run(t)
        assert r["status"] == "NO_WARNING_SIGNS", (t, r["findings"])

def test_scam_patterns_detected():
    for name, (t, code) in SCAMS.items():
        r = run(t)
        assert code in codes(r) and r["status"] == "MATCHES_SCAM_PATTERNS", name

def test_soft_signals_and_hidden_text():
    r = run("Your KYC is pending. Update within 24 hours at http://bit.ly/x1")
    assert r["status"] == "MATCHES_SCAM_PATTERNS" and "urgency" in codes(r)
    assert run("Your KYC is pending, please visit your branch.")["status"] == "CHECK_CAREFULLY"
    assert "hidden_chars" in codes(run("Pay\u200bment due"))
    assert "mixed_script" in codes(run("Your \u0430ccount is ready"))

def test_upi_link_inside_message():
    r = run("Collect cashback: upi://pay?pa=a@bank&pn=Refund&am=5")
    assert r["payments"] and r["status"] in ("CHECK_CAREFULLY", "MATCHES_SCAM_PATTERNS")

def test_registered_brand_with_other_link(tmp_path):
    import json
    p = tmp_path / "o.json"
    p.write_text(json.dumps({"organisations": {"DemoBank": {"domains": ["demobank.example"], "source": "test"}}}))
    bad = message.check("DemoBank: verify your account at http://secure-pay.example.net/login", str(p))
    assert "brand_link_mismatch" in codes(bad)
    good = message.check("DemoBank: see https://www.demobank.example/offers", str(p))
    assert "brand_link_mismatch" not in codes(good)
    assert "brand_link_mismatch" not in codes(message.check("DemoBank: Rs 500 debited from your account.", str(p)))

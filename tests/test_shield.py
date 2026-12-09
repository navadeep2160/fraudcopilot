import json
from fraudcopilot.shield import upi, urlcheck, qr

def codes(r): return {f["code"] for f in r["findings"]}

def test_well_formed_is_not_safe():
    r = upi.explain("upi://pay?pa=shop@okbank&pn=Ravi%20Store&am=250.50&cu=INR&tn=Order")
    assert r["status"] == "WELL_FORMED" and r["fields"]["am"] == "250.50" and "Check the recipient" in r["notice"]

def test_malformed_cases():
    assert "pa_missing" in codes(upi.explain("upi://pay?pn=X&am=10"))
    assert "pa_format" in codes(upi.explain("upi://pay?pa=nohandle&am=10"))
    assert "am_format" in codes(upi.explain("upi://pay?pa=a.b@bank&am=-5"))
    assert "am_format" in codes(upi.explain("upi://pay?pa=a.b@bank&am=1.234"))
    assert "cu" in codes(upi.explain("upi://pay?pa=a.b@bank&am=5&cu=USD"))
    assert upi.explain("http://x.com")["status"] == "MALFORMED"

def test_warnings():
    assert "duplicate" in codes(upi.explain("upi://pay?pa=a@bank&pa=b@bank&pn=N"))
    assert "tn_url" in codes(upi.explain("upi://pay?pa=a@bank&pn=N&tn=visit%20http://x.io"))
    assert "lure" in codes(upi.explain("upi://pay?pa=a@bank&pn=N&am=1&tn=Cashback%20refund"))
    assert "pn_scripts" in codes(upi.explain("upi://pay?pa=a@bank&pn=R%D0%B0vi"))
    assert "action" in codes(upi.explain("upi://mandate?pa=a@bank&pn=N"))

def test_url_checks(tmp_path):
    none = str(tmp_path / "none.json")
    assert {"http", "shortener"} <= codes(urlcheck.check("http://bit.ly/x", none))
    assert "ip_host" in codes(urlcheck.check("http://192.168.4.5/login", none))
    assert "punycode" in codes(urlcheck.check("https://xn--pypal-4ve.com", none))
    assert "userinfo" in codes(urlcheck.check("https://bank.com@evil.io/x", none))

def test_brand_registry(tmp_path):
    p = tmp_path / "o.json"
    p.write_text(json.dumps({"organisations": {"DemoBank": {"domains": ["demobank.example"], "source": "test"}}}))
    assert "brand" in codes(urlcheck.check("https://demobank-login.example.net", str(p)))
    assert "official" in codes(urlcheck.check("https://www.demobank.example/x", str(p)))

def test_router():
    assert qr.classify("upi://pay?pa=a@bank&pn=N")["kind"] == "upi_payment"
    assert qr.classify("https://example.org")["kind"] == "url"
    assert qr.classify("WIFI:S:x;T:WPA;P:y;;")["status"] == "NOT_CHECKED"

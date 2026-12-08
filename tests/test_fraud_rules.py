import zipfile
from fraudcopilot.re import codescan, iocs

def test_fraud_chains(tmp_path):
    d = tmp_path / "sources" / "com" / "demo"; d.mkdir(parents=True)
    (d / "A.java").write_text('x = Telephony.Sms.CONTENT_URI;\nFirebaseDatabase.getInstance();\ndial("*21*" + n);\n')
    ids = {c[0] for c in codescan.find_chains(codescan.scan_tree(tmp_path))}
    assert {"sms_to_firebase", "call_forwarding_code"} <= ids

def test_iocs(tmp_path):
    p = tmp_path / "a.apk"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("assets/c.json", "https://demo-default-rtdb.firebaseio.com")
    assert iocs.find_iocs(p)[0][1] == "assets/c.json"

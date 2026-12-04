import os, random, zipfile
from fraudcopilot.evidence import EvidenceStore
from fraudcopilot.pipeline import analyse_text, analyse_apk
from fraudcopilot.apk.dropper import byte_entropy, xor_reveals
from fraudcopilot.stage0.prechecks import levenshtein, registrable


def test_evidence_ids_and_validation():
    s = EvidenceStore()
    assert s.add("rule", "url", "x").id == "E-0001"
    try:
        s.add("magic", "url", "x"); assert False
    except ValueError:
        pass


def test_helpers():
    assert levenshtein("kitten", "sitting") == 3
    assert registrable("echallan.parivahan.gov.in")[0] == "parivahan.gov.in"
    assert byte_entropy(bytes(range(256)) * 10) > 7.99
    assert byte_entropy(b"aaaa") == 0


def test_echallan_apk_lure_is_high():
    r = analyse_text('Your e-challan is pending. Pay immediately to avoid fine: http://parivahan-echallan-pay.xyz/RTO_Challan.apk')
    assert r["risk"]["band"] == "High", r["risk"]
    assert any(e["supports"] == "claim_domain_mismatch" for e in r["evidence"])


def test_official_domain_not_flagged_as_mismatch():
    r = analyse_text("https://echallan.parivahan.gov.in/index/accused-challan")
    assert not any(e["supports"] == "claim_domain_mismatch" for e in r["evidence"])
    assert r["risk"]["band"] != "High"


def test_never_safe_label():
    r = analyse_text("https://www.wikipedia.org")
    assert r["risk"]["band"] in ("Low-indicators", "Needs Verification")
    assert "safe" not in r["risk"]["band"].lower()


def test_xor_dropper_detected_and_fake_apk_fails_gracefully(tmp_path):
    key = 0x5A
    payload = bytes(b ^ key for b in b"PK\x03\x04" + os.urandom(2000))
    apk = tmp_path / "fake.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("AndroidManifest.xml", b"not a real manifest")
        z.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 200)
        z.writestr("assets/payload.bin", payload)
    assert xor_reveals(payload)[0] == key
    r = analyse_apk(str(apk), quarantine=str(tmp_path / "q"))
    types = {e["supports"] for e in r["evidence"]}
    assert "embedded_payload" in types
    assert any(e["type"] == "failure" for e in r["evidence"])   # manifest parse failed -> recorded, not hidden
    assert r["risk"]["band"] != "Low-indicators"


def test_high_entropy_blob_blocks_low(tmp_path):
    random.seed(1)
    apk = tmp_path / "blob.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("AndroidManifest.xml", b"x")
        z.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 100)
        z.writestr("assets/data.dat", bytes(random.getrandbits(8) for _ in range(5000)))
    r = analyse_apk(str(apk), quarantine=str(tmp_path / "q"))
    assert any(e["supports"] == "payload_not_observed" for e in r["evidence"])
    assert r["risk"]["band"] != "Low-indicators"


def test_not_a_zip(tmp_path):
    f = tmp_path / "x.apk"; f.write_bytes(b"hello")
    r = analyse_apk(str(f), quarantine=str(tmp_path / "q"))
    assert r["risk"]["band"] == "Needs Verification"


def test_signature_and_profile_files_not_flagged(tmp_path):
    random.seed(2)
    noise = bytes(random.getrandbits(8) for _ in range(4000))
    apk = tmp_path / "ok.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("AndroidManifest.xml", b"x")
        z.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 100)
        z.writestr("META-INF/CERT.RSA", noise)
        z.writestr("assets/dexopt/baseline.prof", noise)
    r = analyse_apk(str(apk), quarantine=str(tmp_path / "q"))
    assert not any(e["type"] == "entropy" for e in r["evidence"])

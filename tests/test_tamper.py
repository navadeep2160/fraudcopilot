import zipfile
from fraudcopilot.apk import dropper
from fraudcopilot.evidence import EvidenceStore

def test_false_encryption_flag_is_reported(tmp_path):
    p = tmp_path / "t.apk"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("assets/a.bin", "hello" * 50)
    d = bytearray(p.read_bytes())
    for sig, off in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        i = d.find(sig)
        while i != -1:
            d[i + off] |= 1
            i = d.find(sig, i + 4)
    p.write_bytes(d)
    store = EvidenceStore()
    dropper.scan_apk_entries(str(p), store)
    assert any("flagged encrypted" in e["value"] for e in store.to_list())

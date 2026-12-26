import zipfile
from fraudcopilot.apk.intake import intake
from fraudcopilot.evidence import EvidenceStore
from fraudcopilot import kb


def test_traversal_is_refused(tmp_path):
    p = tmp_path / "sample.apk"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("AndroidManifest.xml", "fixture")
        z.writestr("../outside", "fixture")
    store = EvidenceStore()
    assert not intake(p, store, tmp_path / "q").ok
    assert not (tmp_path / "outside").exists()


def test_scored_evidence_has_location_and_kb_entry():
    s = EvidenceStore()
    for typ in ["failure", "rule_hit"]:
        e = s.add("rule", typ, "test", points=1)
        assert e.location and e.supports in kb.claims()

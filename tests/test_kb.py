import json, re, zipfile
from pathlib import Path
from fraudcopilot import kb
from fraudcopilot.re import codescan

SUPPORTS_FROM_RULES = {"embedded_payload", "dynamic_code_loading", "payload_not_observed", "anti_analysis", "bank_impersonation",
                       "bank_name_unverified", "identity_verified", "label_obfuscation", "hidden_app", "fake_store_ui", "ioc_match"}

def test_every_rule_claim_has_a_knowledge_base_entry():
    cl = kb.claims()
    for c in codescan.CHAINS:
        assert c[4] in cl, c[4]
    assert SUPPORTS_FROM_RULES <= set(cl)

def test_claims_are_sourced_and_attack_ids_exist():
    cl, src, tech = kb.claims(), kb.sources(), kb.attack()["techniques"]
    for k, c in cl.items():
        assert c["status"] in ("report-backed", "partly report-backed", "technique-defined", "informational", "unsourced"), k
        for a in c["attack"]:
            assert a["id"] in tech, (k, a["id"])
        for e in c["evidence"]:
            assert e["source"] in src, (k, e["source"])
        if c["status"].endswith("report-backed"):
            assert c["evidence"], k

def test_indicators_are_well_formed():
    for i in kb.indicators():
        assert i["source"] in kb.sources()
        if i["type"] in ("sha256", "cert_sha256"):
            assert len(i["value"]) == 64 and i["value"] == i["value"].lower()

def test_manifest_rules():
    m = {"app_name": "Bank\u200b\u200bCard", "permissions": ["android.permission.READ_SMS", "android.permission.REQUEST_INSTALL_PACKAGES"],
         "components": {"activities": [{"name": "A", "categories": []}], "services": [{"name": "V", "permission": "android.permission.BIND_VPN_SERVICE"}]}}
    got = {f["supports"] for f in kb.manifest_findings(m)}
    assert got == {"label_obfuscation", "defense_evasion", "hidden_app"}
    ok = {"app_name": "Notes", "permissions": ["android.permission.READ_SMS"], "components": {"activities": [{"name": "A", "categories": ["android.intent.category.LAUNCHER"]}], "services": []}}
    assert kb.manifest_findings(ok) == []
    old = {"app_name": "X", "permissions": ["android.permission.READ_SMS"], "components": {"activities": [{"name": "A"}], "services": []}}
    assert kb.manifest_findings(old) == []

def make_apk(tmp_path, files):
    p = tmp_path / "t.apk"
    with zipfile.ZipFile(p, "w") as z:
        for n, d in files.items():
            z.writestr(n, d)
    return str(p)

def test_asset_and_ioc_matching(tmp_path):
    apk = make_apk(tmp_path, {"assets/ui.html": "<h1>Google Play</h1> Update Available 4.7 reviews", "assets/x3P0bJwo1irI": b"zz",
                              "classes.dex": b"..bhdoepmnbhfredgt-default-rtdb.firebaseio.com.."})
    assert [f["supports"] for f in kb.asset_findings(apk)] == ["fake_store_ui"]
    m = {"package": "org.novaad.stoneyz", "certificates": [{"sha256": "6215f00baa4bf18bab5792fc796bfc5555917240f14f7c7e672d956888d75c96", "sha1": ""}], "components": {"services": [{"name": "x.ApkShieldVpnService"}]}}
    got = kb.ioc_matches(m, "ab" * 32, apk)
    kinds = " ".join(f["value"] for f in got)
    for needle in ("package: org.novaad.stoneyz", "cert_sha256", "component: ApkShieldVpnService", "asset_name: x3P0bJwo1irI", "string: bhdoepmnbhfredgt"):
        assert needle in kinds, needle
    assert all(f["supports"] == "ioc_match" and "CloudSEK" in f["value"] for f in got)
    other = " ".join(f["value"] for f in kb.ioc_matches({"package": "org.fdroid.fdroid", "certificates": []}, "00" * 32, apk))
    assert "package: org.novaad" not in other and "asset_name: x3P0bJwo1irI" in other
    clean = make_apk(tmp_path, {"classes.dex": b"nothing"})
    assert kb.ioc_matches({"package": "org.fdroid.fdroid", "certificates": []}, "00" * 32, clean) == []

def test_extra_indicator_file_and_hash(tmp_path, monkeypatch):
    apk = make_apk(tmp_path, {"classes.dex": b"x"})
    extra = tmp_path / "extra.json"
    extra.write_text(json.dumps({"indicators": [{"id": "T-1", "type": "sha256", "value": "ab" * 32, "context": "test fixture", "source": "LOCAL-TEST", "source_info": {"publisher": "test fixture, not a real report", "date": "n/a"}}]}))
    monkeypatch.setenv("FC_KB_EXTRA_IOCS", str(extra))
    got = kb.ioc_matches({"package": "p"}, "ab" * 32, apk)
    assert len(got) == 1 and got[0]["points"] == 60 and "not a real report" in got[0]["value"] and "CloudSEK" not in got[0]["value"]

def test_render_references():
    ev = [{"id": "E-0001", "supports": "anti_analysis"}, {"id": "E-0002", "supports": "not_in_kb"}, {"id": "E-0003", "supports": ""}]
    text = "\n".join(kb.render_references(ev))
    assert "T1406" in text and "attack.mitre.org/techniques/T1406/" in text and "CloudSEK" in text and "not_in_kb" in text
    assert kb.render_references([{"id": "E-1", "supports": ""}]) == []


def test_every_supports_code_in_the_source_has_an_entry():
    root = Path(kb.__file__).parent
    found = set()
    for f in root.rglob("*.py"):
        found |= set(re.findall(r'supports\s*=\s*"([a-z_]+)"', f.read_text()))
    missing = found - set(kb.claims())
    assert not missing, "codes with no knowledge-base entry: " + ", ".join(sorted(missing))

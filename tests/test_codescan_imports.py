from fraudcopilot.re.codescan import scan_tree, find_chains

def test_imports_alone_are_not_behaviour(tmp_path):
    d = tmp_path / "sources" / "com" / "demo"
    d.mkdir(parents=True)
    (d / "A.java").write_text("import android.provider.Telephony;\nimport android.telephony.SmsManager;\nclass A {}\n")
    cs = scan_tree(tmp_path)
    assert cs.hits == {} and find_chains(cs) == []

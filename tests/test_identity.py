import json
from fraudcopilot.re import identity

def reg(tmp_path):
    p = tmp_path / "r.json"
    p.write_text(json.dumps({"banks": {"SBI": [{"package": "com.real.sbi", "sha256": "aa"}]}}))
    return str(p)

def man(pkg, cert):
    return {"package": pkg, "app_name": "SBI Card Service", "certificates": [{"sha256": cert}]}

def test_registry_logic(tmp_path):
    r = reg(tmp_path)
    assert identity.check(man("com.real.sbi", "aa"), r)[0]["supports"] == "identity_verified"
    assert identity.check(man("com.real.sbi", "bb"), r)[0]["points"] == 40
    assert identity.check(man("com.fake.card", "bb"), r)[0]["points"] == 35
    assert identity.check({"package": "x", "app_name": "Notes"}, r) == []
    assert identity.check(man("a", "b"), str(tmp_path / "none.json"))[0]["points"] == 0

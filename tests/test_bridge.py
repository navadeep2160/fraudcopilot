import os, pytest
from pathlib import Path
from fraudcopilot.apk.drebin_features import raw_tokens

APK = Path(os.environ.get("FC_TEST_APK", "data/raw/benign/fdroid.apk"))


@pytest.mark.skipif(not APK.exists(), reason="put a benign APK at data/raw/benign/fdroid.apk (or set FC_TEST_APK)")
def test_raw_tokens_on_real_apk():
    t = raw_tokens(str(APK))
    assert t["ActivityList"] and t["RequestedPermissionList"] is not None
    assert all("/" not in h and h == h.lower() for h in t["URLDomainList"])
    assert any(x.startswith("android.") for x in t["IntentFilterList"])

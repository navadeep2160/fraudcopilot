import zipfile
from fraudcopilot.evidence import EvidenceStore
from fraudcopilot.metadata import screen


def test_accessibility_config_preserves_declared_false(tmp_path):
    p = tmp_path / "readable.zip"
    with zipfile.ZipFile(p, "w") as f:
        f.writestr(
            "res/xml/service.xml",
            '<accessibility-service xmlns:android="http://schemas.android.com/apk/res/android" android:isAccessibilityTool="false"/>',
        )
    store = EvidenceStore()
    data = screen(p, {}, {"status": "unavailable"}, store)
    assert data["accessibility"][0]["isAccessibilityTool"] == "false"
    assert store.all()[0].points == 0

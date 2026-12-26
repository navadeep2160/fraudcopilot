import base64
import os
import shutil
import subprocess
from pathlib import Path
import pytest
from fraudcopilot.evidence import EvidenceStore
from fraudcopilot.re.signature import verify


def test_missing_apksigner(tmp_path, monkeypatch):
    monkeypatch.setenv("FC_APKSIGNER", str(tmp_path / "absent"))
    store = EvidenceStore()
    assert verify(tmp_path / "input", store)["status"] == "unavailable"
    assert store.all()[0].type == "failure"


@pytest.mark.skipif(not (os.getenv("FC_APKSIGNER") or shutil.which("apksigner")), reason="Android SDK apksigner unavailable")
def test_real_original_signature(tmp_path):
    data = base64.b64decode(Path("tests/fixtures/inventory.b64").read_text())
    target = tmp_path / "app.apk"
    target.write_bytes(data)
    assert verify(target, EvidenceStore())["status"] == "verified"
    target.write_bytes(b"not an APK")
    assert verify(target, EvidenceStore())["status"] == "unverified"

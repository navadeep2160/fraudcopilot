import base64
from pathlib import Path
import zipfile
from fraudcopilot.evidence import EvidenceStore
from fraudcopilot.re.stages import inspect


def fixture(tmp_path):
    apk = tmp_path / "root.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr(
            "assets/child.apk",
            base64.b64decode(Path("tests/fixtures/inventory.b64").read_text()),
        )
        z.writestr("assets/stage.enc", b"opaque")
    return apk


def test_readable_and_opaque(tmp_path):
    store = EvidenceStore()
    tree = inspect(fixture(tmp_path), store)
    assert tree["children"][0]["parent"] == tree["root"]
    assert tree["children"][0]["features"]["parsed"]
    assert store.has_support("payload_not_observed")


def test_global_stage_budget(tmp_path):
    store = EvidenceStore()
    assert inspect(fixture(tmp_path), store, max_bytes=32)["children"] == []
    assert store.has_support("payload_not_observed")

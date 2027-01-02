import base64
from pathlib import Path
import pytest
from fraudcopilot.features import definitions, extract_vector, validate_model, spec_hash


def test_permission_parity_on_authored_app(tmp_path):
    path = tmp_path / "fixture.apk"
    path.write_bytes(base64.b64decode(Path("tests/fixtures/inventory.b64").read_text()))
    values = dict(zip([x["name"] for x in definitions()], extract_vector(path)))
    from androguard.core.apk import APK

    permissions = set(APK(str(path)).get_permissions())
    for f in definitions():
        if f["group"] == "RequestedPermissionList":
            assert values[f["name"]] == int(f["token"] in permissions)


def test_model_requires_current_spec():
    validate_model({"feature_spec_sha256": spec_hash()})
    with pytest.raises(ValueError):
        validate_model({"feature_spec_sha256": "stale"})

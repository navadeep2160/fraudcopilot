from hashlib import sha256
import json
from pathlib import Path
import pytest


def test_refit_tolerance_and_attestation(tmp_path, monkeypatch):
    scripts = Path(__file__).resolve().parents[1] / "scripts"
    monkeypatch.syspath_prepend(str(scripts))
    from rebuild_reference_models import verify_refit

    def write(folder, weight):
        folder.mkdir(exist_ok=True)
        raw = json.dumps({"weights": [weight], "feature": "identity"}).encode()
        (folder / "url.json").write_bytes(raw)
        return {
            "url": {"data_sha256": "a" * 64, "model_sha256": sha256(raw).hexdigest()}
        }

    frozen, fitted = tmp_path / "frozen", tmp_path / "fitted"
    pinned = write(frozen, 1.0)
    actual = write(fitted, 1.0 + 1e-13)
    assert not verify_refit(actual, pinned, fitted, frozen)["url"]["byte_identical"]
    with pytest.raises(ValueError):
        verify_refit(write(fitted, 1.1), pinned, fitted, frozen)
    write(frozen, 1.1)
    with pytest.raises(ValueError):
        verify_refit(actual, pinned, fitted, frozen)

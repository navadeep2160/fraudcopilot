import pytest
from fraudcopilot.shield.listing_claim import compare


@pytest.mark.parametrize(
    "parsed,permissions,quote,expected",
    [
        (True, ["android.permission.CAMERA"], "No camera", "CONFLICT"),
        (True, [], "No camera", "NO_DECLARATION"),
        (False, [], "No camera", "COULD_NOT_CHECK"),
        (True, [], "Invented", "COULD_NOT_CHECK"),
    ],
)
def test_annotated_denial(parsed, permissions, quote, expected):
    case = {
        "sha256": "a" * 64,
        "features": {"parsed": parsed, "permissions": permissions},
    }
    assert (
        compare("No camera used", quote, "android.permission.CAMERA", case)["status"]
        == expected
    )

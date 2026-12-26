from datetime import date
import csv
import pytest
import qrcode
from PIL import ImageOps
from fraudcopilot.shield.citizen import assess, offer, recovery
from fraudcopilot.shield.learned import train


@pytest.mark.parametrize(
    "invert,rotate,box,correction",
    [(False, 0, 5, 1), (True, 90, 7, 2), (False, 180, 9, 0)],
)
def test_qr_renderings_have_identical_destination(
    tmp_path, invert, rotate, box, correction
):
    payload = "https://example.org/services/help"
    q = qrcode.QRCode(box_size=box, error_correction=correction)
    q.add_data(payload)
    q.make(fit=True)
    im = q.make_image().convert("L").rotate(rotate)
    if invert:
        im = ImageOps.invert(im)
    path = tmp_path / "qr.png"
    im.save(path)
    result = assess("qr", str(path))
    assert result["codes"][0]["payload"] == payload
    assert result["codes"][0]["result"] == assess("url", payload)


def test_leads_and_dated_guidance():
    assert offer("A registration fee is required")["leads"]
    assert recovery("upi_dispute", date(2028, 1, 1))["steps"][0]["stale"]
    assert assess("message", "hello")["model"]["status"] == "model unavailable"


def test_url_training_covers_deep_links(tmp_path):
    file = tmp_path / "urls.csv"
    with file.open("w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["value", "label", "date", "split", "label_source"])
        for i, split in enumerate(("fit", "calibration", "test")):
            for j, (suffix, label) in enumerate(
                [("", 0), ("/info", 0), ("", 1), ("/verify", 1)]
            ):
                writer.writerow(
                    [
                        f"https://org{i}{j}.com" + suffix,
                        label,
                        f"202{i}-01-01T00:00:00Z",
                        split,
                        "authored test",
                    ]
                )
    result = train(file, "url", tmp_path / "model.json")
    assert set(result["test_by_stratum"]) == {"root", "deep"}

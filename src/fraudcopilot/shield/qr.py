"""Read a QR image and explain every code in it. Decoding comes first; no image model decides what a payment does."""
import hashlib
import os
from pathlib import Path
from . import upi, urlcheck

DETECTOR_FILES = {
    "detect.prototxt": "e8acfc395caf443a47f15686a9b9207b36cb8f7e6ceb8fbaf6466665e68a9466",
    "detect.caffemodel": "cc49b8c9babaf45f3037610fe499df38c8819ebda29e90ca9f2e33270f6ef809",
}


def classify(payload: str) -> dict:
    p = (payload or "").strip()
    low = p.lower()
    if low.startswith("upi://"):
        return upi.explain(p)
    if low.startswith(("http://", "https://")):
        return urlcheck.check(p)
    kind = next((k for k in ("wifi:", "tel:", "sms:", "smsto:", "mailto:", "geo:", "begin:vcard") if low.startswith(k)), "text")
    return {"kind": kind, "status": "NOT_CHECKED", "findings": [{"severity": "info", "code": "unsupported", "text": f"Payload type '{kind}' is not analysed"}]}


def read_image(path: str):
    import cv2
    from PIL import Image
    with Image.open(path) as image:
        if image.width * image.height > 12_000_000 or max(image.size) > 8192:
            raise ValueError("QR image dimensions exceed the local processing budget")
    img = cv2.imread(path)
    if img is None:
        raise ValueError("Cannot read image")
    return img


def classical_decode(img):
    import cv2
    det = cv2.QRCodeDetector()
    ok, texts, _, _ = det.detectAndDecodeMulti(img)
    out = [t for t in (texts if ok else []) if t]
    if not out:
        t, _, _ = det.detectAndDecode(img)
        out = [t] if t else []
    if not out:
        inverse = cv2.bitwise_not(img)
        ok, texts, _, _ = det.detectAndDecodeMulti(inverse)
        out = [t for t in texts if t] if ok else []
        if not out:
            text, _, _ = det.detectAndDecode(inverse)
            out = [text] if text else []
    return out


def analyse_image(path: str) -> dict:
    import cv2
    img = read_image(path)
    payloads = []
    pack = os.environ.get("FC_REFERENCE_MODELS")
    folder = Path(pack) / "qr" if pack else None
    detector = {"task": "localize QR symbols", "status": "weights unavailable"}
    if folder and folder.is_dir():
        try:
            paths = [folder / name for name in DETECTOR_FILES]
            for p in paths:
                if hashlib.sha256(p.read_bytes()).hexdigest() != DETECTOR_FILES[p.name]:
                    raise ValueError("QR checkpoint mismatch")
            net = cv2.wechat_qrcode_WeChatQRCode(*(str(p) for p in paths))
            texts, _ = net.detectAndDecode(img)
            payloads = list(dict.fromkeys(t for t in texts if t))
            detector.update(status="ran", decoded=len(payloads), model_sha256=DETECTOR_FILES["detect.caffemodel"])
        except (AttributeError, cv2.error, ValueError, OSError):
            detector["status"] = "checkpoint or inference unavailable"
    # The independent decoder can recover additional symbols on mixed-code images.
    payloads = list(dict.fromkeys([*payloads, *classical_decode(img)]))
    return {"codes": [{"payload": p, "result": classify(p)} for p in payloads],
            "status": "DECODED" if payloads else "NO_QR_FOUND", "image_model": detector}


def decode_image(path: str) -> list:
    return [row["payload"] for row in analyse_image(path)["codes"]]

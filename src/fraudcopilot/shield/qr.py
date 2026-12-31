"""Read a QR image and explain every code in it. Decoding comes first; no image model decides what a payment does."""
from . import upi, urlcheck


def classify(payload: str) -> dict:
    p = (payload or "").strip()
    low = p.lower()
    if low.startswith("upi://"):
        return upi.explain(p)
    if low.startswith(("http://", "https://")):
        return urlcheck.check(p)
    kind = next((k for k in ("wifi:", "tel:", "sms:", "smsto:", "mailto:", "geo:", "begin:vcard") if low.startswith(k)), "text")
    return {"kind": kind, "status": "NOT_CHECKED", "findings": [{"severity": "info", "code": "unsupported", "text": f"Payload type '{kind}' is not analysed"}]}


def decode_image(path: str) -> list:
    import cv2
    from PIL import Image
    with Image.open(path) as image:
        if image.width * image.height > 12_000_000 or max(image.size) > 8192:
            raise ValueError("QR image dimensions exceed the local processing budget")
    img = cv2.imread(path)
    if img is None:
        raise ValueError("Cannot read image")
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
    payloads = decode_image(path)
    if not payloads:
        return {"codes": [], "status": "NO_QR_FOUND"}
    return {"codes": [{"payload": p, "result": classify(p)} for p in payloads], "status": "DECODED"}

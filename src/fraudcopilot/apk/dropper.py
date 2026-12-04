"""Stage 4 (part): dropper indicators. Entropy, magic bytes, single-byte XOR reveal. Carving to depth 3 comes next (spike S4).
Rule: an unrecovered high-entropy blob => 'payload not observed', which blocks a Low band."""
from __future__ import annotations
import math, zipfile
from collections import Counter
from ..evidence import EvidenceStore

ZIP_MAGIC, DEX_MAGIC = b"PK\x03\x04", b"dex\n"
KNOWN_MEDIA = (".png", ".jpg", ".jpeg", ".webp", ".gif", ".mp3", ".ogg", ".mp4", ".webm", ".ttf", ".otf", ".woff", ".woff2", ".arsc", ".xml", ".txt", ".json", ".so", ".kotlin_module", ".version", ".properties", ".prof", ".profm", ".rsa", ".dsa", ".ec", ".sf", ".mf")
ENTROPY_THRESHOLD = 7.0   # bits/byte, TO TUNE on benign apps
SAMPLE = 1024 * 1024


def byte_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())


def xor_reveals(data: bytes) -> tuple[int, str] | None:
    """Return (key, kind) if a single-byte XOR key turns the header into ZIP/DEX magic."""
    head = data[:4]
    if len(head) < 4:
        return None
    for key in range(1, 256):
        dec = bytes(b ^ key for b in head)
        if dec == ZIP_MAGIC:
            return key, "ZIP/APK"
        if dec == DEX_MAGIC:
            return key, "DEX"
    return None


def scan_apk_entries(path: str, store: EvidenceStore) -> dict:
    found = {"candidates": 0, "recovered": 0, "entropy": 0}
    try:
        with zipfile.ZipFile(path) as z:
            for info in z.infolist():
                name = info.filename
                if info.is_dir() or name == "AndroidManifest.xml" or name.endswith(".dex"):
                    continue
                if name.startswith(("META-INF/", "assets/dexopt/")) or name.lower().endswith(KNOWN_MEDIA):
                    continue
                data = z.read(info)[:SAMPLE]
                if len(data) < 64:
                    continue
                if data[:4] in (ZIP_MAGIC, DEX_MAGIC):
                    store.add("static", "dropper", f"{name}: embedded {'ZIP/APK' if data[:4]==ZIP_MAGIC else 'DEX'} in plain form",
                              location=name, points=25, supports="embedded_payload")
                    found["candidates"] += 1; found["recovered"] += 1
                    continue
                hit = xor_reveals(data)
                if hit:
                    store.add("static", "dropper", f"{name}: single-byte XOR (key 0x{hit[0]:02x}) reveals hidden {hit[1]}",
                              location=name, points=40, supports="embedded_payload", note="Typical dropper behaviour. Next: carve and analyse recursively.")
                    found["candidates"] += 1; found["recovered"] += 1
                    continue
                H = byte_entropy(data)
                if H >= ENTROPY_THRESHOLD:
                    store.add("static", "entropy", f"{name}: high-entropy blob ({H:.2f} bits/byte), no known format",
                              location=name, points=(15 if found["entropy"] == 0 else 5), supports="payload_not_observed",
                              note="Possibly encrypted payload; not recovered. Result cannot be Low.")
                    found["candidates"] += 1; found["entropy"] += 1
    except zipfile.BadZipFile:
        store.add("rule", "failure", "Could not read APK entries for dropper scan", location="dropper")
    return found

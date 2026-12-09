"""Stage 4 (part): dropper indicators, designed to avoid the false alarms seen on 41 real benign apps.
Design rules:
 - A high-entropy file alone is NOT suspicious (compressed assets look random). It only matters if the app can also load code at runtime
   (DexClassLoader / InMemoryDexClassLoader referenced in its DEX). Then it is "payload not observed", which blocks a Low band.
 - A plain ZIP inside the APK is only suspicious if it contains an AndroidManifest.xml or code (.dex/.class). Data archives are ignored.
 - Files in known compressed/media/font/database formats are skipped by magic bytes, not only by extension.
 - Total dropper points are capped, so many weak hits cannot add up to a 'High'."""
from __future__ import annotations
import io, math, zipfile
from collections import Counter
from ..evidence import EvidenceStore
from .dexrefs import parse_dex

ZIP_MAGIC, DEX_MAGIC = b"PK\x03\x04", b"dex\n"
KNOWN_MEDIA = (".png", ".jpg", ".jpeg", ".webp", ".gif", ".mp3", ".ogg", ".mp4", ".webm", ".ttf", ".otf", ".woff", ".woff2", ".arsc", ".xml",
               ".txt", ".json", ".so", ".kotlin_module", ".version", ".properties", ".prof", ".profm", ".rsa", ".dsa", ".ec", ".sf", ".mf")
KNOWN_MAGICS = (b"\x1f\x8b", b"\x28\xb5\x2f\xfd", b"\xfd7zXZ\x00", b"BZh", b"7z\xbc\xaf\x27\x1c", b"\x89PNG", b"\xff\xd8\xff", b"GIF8",
                b"OggS", b"ID3", b"wOFF", b"wOF2", b"OTTO", b"\x00\x01\x00\x00", b"SQLite format 3\x00", b"\xc6\x1f\xbc\x03", b"%PDF")
LOADER_CLASSES = {"Ldalvik/system/DexClassLoader;", "Ldalvik/system/InMemoryDexClassLoader;",
                  "Landroid/content/pm/PackageInstaller;", "Landroid/content/pm/PackageInstaller$Session;"}
ENTROPY_THRESHOLD = 7.0      # bits/byte, TO TUNE on benign apps
SAMPLE = 1024 * 1024
MAX_INNER_ZIP = 32 * 1024 * 1024
POINT_CAP = 60.0


def clear_encrypted_flags(z: zipfile.ZipFile) -> list:
    """Some malware marks ZIP entries as encrypted although they are readable, which breaks analysis tools. Clear the flag and report it."""
    bad = []
    for i in z.infolist():
        if i.flag_bits & 0x1:
            i.flag_bits &= ~0x1
            bad.append(i.filename)
    return bad


def byte_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())


def xor_reveals(data: bytes):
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


def known_format(head: bytes) -> bool:
    if head.startswith(KNOWN_MAGICS):
        return True
    return (head[:4] == b"RIFF" and head[8:12] == b"WEBP") or head[4:8] in (b"ftyp", b"TFL3")


def inspect_zip(blob: bytes) -> str:
    """'apk' | 'code' | 'data' | 'unreadable'. Reads only the file list; never extracts or executes."""
    try:
        with zipfile.ZipFile(io.BytesIO(blob)) as z:
            names = z.namelist()
    except Exception:
        return "unreadable"
    if "AndroidManifest.xml" in names:
        return "apk"
    if any(n.endswith((".dex", ".class")) for n in names):
        return "code"
    return "data"


def uses_dynamic_loading(z: zipfile.ZipFile) -> bool:
    for n in z.namelist():
        if n.endswith(".dex") and "/" not in n:
            try:
                _, refs = parse_dex(z.read(n))
            except Exception:
                continue
            if any(cls in LOADER_CLASSES for cls, _ in refs):
                return True
    return False


def scan_apk_entries(path: str, store: EvidenceStore) -> dict:
    found = {"candidates": 0, "recovered": 0, "entropy_files": 0, "dynamic_loading": False}
    budget = [POINT_CAP]

    def pts(p: float) -> float:
        p = min(p, budget[0]); budget[0] -= p; return p

    try:
        with zipfile.ZipFile(path) as z:
            tampered = clear_encrypted_flags(z)
            if tampered:
                store.add("static", "dropper", f"{len(tampered)} ZIP entries are flagged encrypted but readable: archive structure altered to hinder analysis",
                          location=tampered[0], points=pts(20), supports="anti_analysis",
                          note="No normal APK does this. Typical of droppers that break analysis tools.")
            loader = uses_dynamic_loading(z)
            found["dynamic_loading"] = loader
            if loader:
                store.add("static", "api", "App references a code loader or package installer", location="dex",
                          points=0, supports="dynamic_code_loading", note="Common in legitimate apps; only matters together with a hidden payload.")
            blobs = []
            for info in z.infolist():
                name = info.filename
                if info.is_dir() or name == "AndroidManifest.xml" or name.endswith(".dex"):
                    continue
                if name.startswith(("META-INF/", "assets/dexopt/")) or name.lower().endswith(KNOWN_MEDIA):
                    continue
                with z.open(info) as f:
                    head = f.read(SAMPLE)
                    if len(head) < 64:
                        continue
                    if head[:4] == ZIP_MAGIC:
                        full = head + f.read(MAX_INNER_ZIP) if info.file_size > SAMPLE else head
                        kind = inspect_zip(full)
                        if kind in ("apk", "code"):
                            store.add("static", "dropper", f"{name}: embedded {'APK' if kind == 'apk' else 'archive containing code'} in plain form", location=name,
                                      points=pts(35 if kind == "apk" else 25), supports="embedded_payload")
                            found["candidates"] += 1; found["recovered"] += 1
                        continue                                  # data archives (fonts, templates, docs) are ignored
                    if head[:4] == DEX_MAGIC:
                        store.add("static", "dropper", f"{name}: embedded DEX code in plain form", location=name, points=pts(30), supports="embedded_payload")
                        found["candidates"] += 1; found["recovered"] += 1
                        continue
                    hit = xor_reveals(head)
                    if hit:
                        key, kind = hit
                        sev = 30
                        if kind == "ZIP/APK":
                            full = bytes(b ^ key for b in (head + f.read(MAX_INNER_ZIP) if info.file_size > SAMPLE else head))
                            inner = inspect_zip(full)
                            sev = 40 if inner in ("apk", "code") else (0 if inner == "data" else 30)
                        else:
                            sev = 40
                        if sev:
                            store.add("static", "dropper", f"{name}: single-byte XOR (key 0x{key:02x}) hides {kind}", location=name, points=pts(sev),
                                      supports="embedded_payload", note="Typical dropper behaviour. Next: carve and analyse recursively.")
                            found["candidates"] += 1; found["recovered"] += 1
                        continue
                    if known_format(head):
                        continue
                    H = byte_entropy(head)
                    if H >= ENTROPY_THRESHOLD:
                        blobs.append((name, H))
            found["entropy_files"] = len(blobs)
            if blobs:
                names = ", ".join(f"{n} ({h:.1f})" for n, h in blobs[:3]) + (f" +{len(blobs)-3} more" if len(blobs) > 3 else "")
                if loader:
                    store.add("static", "entropy", f"{len(blobs)} high-entropy file(s) of unknown format AND the app can load code or install packages: {names}",
                              location=blobs[0][0], points=pts(20), supports="payload_not_observed",
                              note="Possible encrypted payload that was not recovered. Result cannot be Low.")
                else:
                    store.add("static", "entropy", f"{len(blobs)} high-entropy file(s) of unknown format (likely compressed data): {names}",
                              location=blobs[0][0], points=0, note="No code loader or installer found, so this is informational only.")
    except zipfile.BadZipFile:
        store.add("rule", "failure", "Could not read APK entries for dropper scan", location="dropper")
    return found

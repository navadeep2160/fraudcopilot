"""Inspect readable archive contents and preserve coverage gaps."""
from __future__ import annotations
import io
import math
import struct
import zipfile
from collections import Counter
from .dexrefs import parse_dex

MAX_ENTRY = 16 * 1024 * 1024
LOADERS = {"Ldalvik/system/DexClassLoader;", "Ldalvik/system/InMemoryDexClassLoader;"}


def byte_entropy(data):
    if not data:
        return 0.0
    return -sum((n / len(data)) * math.log2(n / len(data)) for n in Counter(data).values())


def scan_apk_entries(path, store):
    budget = 60
    uncertain = []
    loader = False
    try:
        with zipfile.ZipFile(path) as archive:
            for item in archive.infolist():
                name = item.filename
                if item.is_dir():
                    continue
                if item.flag_bits & 1:
                    store.add("static", "failure", "Entry flagged encrypted; contents unavailable", location=name, supports="payload_not_observed")
                    continue
                if item.file_size > MAX_ENTRY:
                    store.add("static", "failure", "Entry exceeds inspection limit", location=name)
                    continue
                if "/" not in name and name.endswith(".dex"):
                    try:
                        _, refs = parse_dex(archive.read(item))
                        loader |= any(cls in LOADERS for cls, _ in refs)
                    except (ValueError, IndexError, OverflowError, struct.error):
                        store.add("static", "failure", "Unreadable DEX method table", location=name)
                    continue
                if not name.startswith(("assets/", "res/raw/")):
                    continue
                data = archive.read(item)
                embedded = data.startswith(b"dex\n")
                if data.startswith(b"PK\x03\x04"):
                    with zipfile.ZipFile(io.BytesIO(data)) as child:
                        embedded = "AndroidManifest.xml" in child.namelist()
                elif not embedded and not data.startswith((b"\x1f\x8b", b"\x89PNG", b"\xff\xd8", b"OggS")) and byte_entropy(data[:65536]) > 7.5:
                    uncertain.append(name)
                if embedded:
                    points = min(30, budget)
                    budget -= points
                    store.add("static", "dropper", "Readable embedded executable", location=name, points=points, supports="embedded_payload")
        if loader:
            store.add("static", "api", "Dynamic loader reference", location="DEX method table", supports="dynamic_code_loading")
        if loader and uncertain:
            store.add("static", "failure", "Opaque asset alongside loader reference", location=uncertain[0], supports="payload_not_observed")
    except (OSError, RuntimeError, ValueError, zipfile.BadZipFile, NotImplementedError) as exc:
        store.add("static", "failure", f"Archive inspection incomplete: {type(exc).__name__}", location="archive")
    return {"loader_reference": loader, "opaque_assets": uncertain}

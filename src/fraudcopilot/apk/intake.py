"""Stage 1: safe intake. Hash, validate structure, zip-bomb guard, copy to quarantine (renamed, read-only). Never executes anything."""
from __future__ import annotations
import hashlib, shutil, zipfile, os
from dataclasses import dataclass
from pathlib import Path
from ..evidence import EvidenceStore

MAX_SIZE = 200 * 1024 * 1024
MAX_UNCOMPRESSED = 1024 * 1024 * 1024
MAX_RATIO = 200
MAX_ENTRIES = 20000


@dataclass
class Intake:
    ok: bool
    sha256: str = ""
    size: int = 0
    quarantine_path: str = ""


def intake(path: str | Path, store: EvidenceStore, quarantine_dir: str | Path = "quarantine") -> Intake:
    p = Path(path)
    if not p.is_file():
        store.add("rule", "failure", f"File not found: {p}", location="intake", points=0)
        return Intake(False)
    size = p.stat().st_size
    if size > MAX_SIZE:
        store.add("rule", "failure", f"File too large ({size} bytes)", location="intake")
        return Intake(False, size=size)
    h = hashlib.sha256(p.read_bytes()).hexdigest()
    if not zipfile.is_zipfile(p):
        store.add("rule", "failure", "Not a valid ZIP/APK container", location="intake", supports="invalid_container")
        return Intake(False, h, size)
    with zipfile.ZipFile(p) as z:
        infos = z.infolist()
        total = sum(i.file_size for i in infos)
        if len(infos) > MAX_ENTRIES or total > MAX_UNCOMPRESSED or (size and total / size > MAX_RATIO):
            store.add("rule", "failure", "Archive looks like a zip bomb; refusing to analyse", location="intake", points=10)
            return Intake(False, h, size)
        names = {i.filename for i in infos}
        for entry in infos:
            name = entry.filename.replace(chr(92), "/")
            if name.startswith("/") or ":" in name or ".." in name.split("/") or len(names) != len(infos):
                store.add("rule", "failure", "Ambiguous or unsafe archive path", location="intake")
                return Intake(False, h, size)
            if entry.flag_bits & 1:
                store.add("static", "failure", "Archive entry flagged encrypted", location=name, supports="payload_not_observed")
                return Intake(False, h, size)
            if entry.file_size > MAX_RATIO * max(1, entry.compress_size):
                store.add("rule", "failure", "Entry exceeds compression budget", location=name)
                return Intake(False, h, size)
    if "AndroidManifest.xml" not in names:
        store.add("rule", "failure", "No AndroidManifest.xml: not a valid APK", location="intake")
        return Intake(False, h, size)
    if not any(n.endswith(".dex") for n in names):
        store.add("rule", "failure", "No classes.dex found (unusual; may be hidden/packed)", location="intake", points=10)
    q = Path(quarantine_dir)
    q.mkdir(parents=True, exist_ok=True)
    dest = q / f"{h}.apk.bin"
    if not dest.exists():
        shutil.copyfile(p, dest)
        os.chmod(dest, 0o400)
    return Intake(True, h, size, str(dest))

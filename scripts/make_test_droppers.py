"""Harmless test files: a benign APK hidden inside another benign APK. Static testing only."""
import os, zipfile
from pathlib import Path
host = "data/raw/benign/fdroid.apk"
payload = Path("data/raw/benign/fd_com.ashkanrafiee.libresmsbackup.apk").read_bytes()
variants = {"plain": payload, "xor": bytes(b ^ 0x5A for b in payload), "encrypted_like": os.urandom(len(payload))}
out = Path("data/synthetic/droppers"); out.mkdir(parents=True, exist_ok=True)
for name, blob in variants.items():
    with zipfile.ZipFile(host) as src, zipfile.ZipFile(out / f"{name}.apk", "w") as dst:
        for i in src.infolist():
            dst.writestr(i, src.read(i))
        dst.writestr("assets/update.bin", blob)
    print("made", name)

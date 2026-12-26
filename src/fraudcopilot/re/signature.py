"""Verify the original APK using the Android SDK apksig implementation."""

import os
import re
import shutil
import subprocess


def verify(path, store):
    binary = os.environ.get("FC_APKSIGNER") or shutil.which("apksigner")
    result = {"status": "unavailable", "signers": []}
    if binary:
        try:
            proc = subprocess.run(
                [binary, "verify", "--print-certs", str(path)],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            if proc.returncode == 0:
                result["status"] = "verified"
                result["signers"] = re.findall(
                    r"certificate SHA-256 digest:\s*([a-fA-F0-9]{64})", proc.stdout
                )
            else:
                result["status"] = "unverified"
        except (OSError, subprocess.TimeoutExpired, UnicodeError):
            pass
    store.add(
        "static",
        "metadata" if result["status"] == "verified" else "failure",
        "APK signature " + result["status"],
        location="original APK signature",
        supports="apk_signature",
    )
    return result

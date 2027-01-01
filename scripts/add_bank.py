"""Register verified signers from an official app obtained on a trusted device."""

import argparse
from datetime import date
import fcntl
import hashlib
import json
import os
from pathlib import Path
import tempfile
from urllib.parse import urlsplit

from fraudcopilot.evidence import EvidenceStore
from fraudcopilot.re.identity import BRANDS
from fraudcopilot.re.investigate import manifest_info
from fraudcopilot.re.signature import verify


def register(apk, brand, package, source):
    url = urlsplit(source)
    if url.scheme != "https" or not url.hostname or url.username:
        raise ValueError(
            "Supply the HTTPS official listing used to identify the installed app"
        )
    result = verify(apk, EvidenceStore())
    if result["status"] != "verified" or not result["signers"]:
        raise ValueError(
            "apksigner could not verify a signing certificate on the original APK"
        )
    meta = manifest_info(apk)
    if meta["package"] != package:
        raise ValueError("Installed package differs from the official listing")
    with apk.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    dest = Path("data/bank_registry.json")
    with dest.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        registry = json.loads(dest.read_text()) if dest.exists() else {"banks": {}}
        entries = registry["banks"].setdefault(brand, [])
        for signer in result["signers"]:
            signer = signer.lower()
            if any(
                x["package"] == package and x["sha256"].lower() == signer
                for x in entries
            ):
                continue
            entries.append(
                dict(
                    package=package,
                    sha256=signer,
                    app_name=meta["app_name"],
                    version=meta["version_name"],
                    source=source,
                    apk_sha256=digest,
                    recorded=date.today().isoformat(),
                )
            )
        with tempfile.NamedTemporaryFile("w", dir=dest.parent, delete=False) as temp:
            json.dump(registry, temp, indent=2)
            temp.write("\n")
        os.replace(temp.name, dest)
    return result["signers"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--brand", required=True, choices=sorted(BRANDS))
    parser.add_argument("--package", required=True)
    parser.add_argument(
        "--source", required=True, help="Verified first-party or official store listing"
    )
    parser.add_argument("apk", type=Path)
    args = parser.parse_args()
    print(
        "Verified fingerprints:",
        *register(args.apk, args.brand, args.package, args.source),
    )

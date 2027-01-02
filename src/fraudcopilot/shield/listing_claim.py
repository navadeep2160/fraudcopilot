"""Compare an analyst-annotated denial with the linked original manifest."""

import hashlib
import re


def compare(listing, quote, permission, report):
    features = report.get("features", {})
    digest = report.get("sha256") or ""
    result = {
        "status": "COULD_NOT_CHECK",
        "quote": quote,
        "permission": permission,
        "apk_sha256": digest,
        "listing_sha256": hashlib.sha256(listing.encode()).hexdigest(),
        "location": "AndroidManifest.xml",
        "supports": "listing_discrepancy",
    }
    if (
        not re.fullmatch(r"[a-f0-9]{64}", digest)
        or not quote.strip()
        or quote not in listing
        or not re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+", permission)
        or not features.get("parsed")
        or not isinstance(features.get("permissions"), list)
    ):
        return result
    result["status"] = (
        "CONFLICT" if permission in features["permissions"] else "NO_DECLARATION"
    )
    return result

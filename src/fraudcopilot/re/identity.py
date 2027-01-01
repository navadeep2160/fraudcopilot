"""Does an app that uses a bank's name match the genuine app? Genuine package names and certificate hashes come from the registry,
which is filled only from real installs (scripts/add_bank.py). A bank-named app is never called genuine without a registry match."""
import json, re
from pathlib import Path

BRANDS = {"SBI": [r"\bsbi\b", r"state bank of india", r"\byono\b"], "HDFC": [r"\bhdfc\b"], "ICICI": [r"\bicici\b"],
          "Axis": [r"\baxis bank\b", r"\baxis mobile\b"], "Kotak": [r"\bkotak\b"], "PNB": [r"\bpnb\b", r"punjab national bank"],
          "Bank of Baroda": [r"bank of baroda", r"\bbob world\b"], "Canara": [r"\bcanara\b"], "Union Bank": [r"union bank"],
          "IndusInd": [r"\bindusind\b"], "Yes Bank": [r"\byes bank\b"], "IDFC": [r"\bidfc\b"], "BHIM": [r"\bbhim\b"]}
REGISTRY = "data/bank_registry.json"


def load_registry(path=REGISTRY):
    p = Path(path)
    return json.loads(p.read_text()).get("banks", {}) if p.exists() else {}


def brand_of(label):
    low = (label or "").lower()
    for brand, pats in BRANDS.items():
        if any(re.search(x, low) for x in pats):
            return brand
    return None


def check(manifest, registry_path=REGISTRY):
    """Return a list of dicts: value, points, supports, note."""
    pkg, label = manifest.get("package"), manifest.get("app_name")
    brand = brand_of(label)
    if not brand:
        return []
    certs = {c["sha256"].lower() for c in manifest.get("certificates", [])}
    entries = load_registry(registry_path).get(brand, [])
    if not entries:
        return [{"value": f"App name uses '{brand}' but no genuine {brand} app is in the registry: identity not verified", "points": 0,
                 "supports": "bank_name_unverified", "note": "Add the genuine app with scripts/add_bank.py to enable the check."}]
    matches = [e for e in entries if e["package"] == pkg]
    if matches:
        if not certs:
            return [{"value": "No verified signing fingerprint available for comparison", "points": 0,
                     "supports": "bank_name_unverified", "note": "Inspect the original signed APK."}]
        if any(e["sha256"].lower() in certs for e in matches):
            return [{"value": f"Package and signing certificate match a registered {brand} app", "points": 0,
                     "supports": "identity_verified", "note": "Registry identity match only."}]
        return [{"value": f"Package matches a registered {brand} app but the signing certificate differs", "points": 40,
                 "supports": "bank_impersonation", "note": "Check signing-key rotation and installation source."}]
    return [{"value": f"App name uses '{brand}' but the package '{pkg}' is not a registered genuine {brand} package", "points": 35,
             "supports": "bank_impersonation", "note": "Possible impersonation. Verify the source before use."}]
BRANDS["Libre SMS (demo)"] = [r"libre sms"]

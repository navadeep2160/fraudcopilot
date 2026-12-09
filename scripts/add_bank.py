"""Add a genuine bank app to data/bank_registry.json from an APK you extracted from your own phone."""
import argparse, json
from pathlib import Path
from fraudcopilot.re.identity import BRANDS
from fraudcopilot.re.investigate import manifest_info

ap = argparse.ArgumentParser()
ap.add_argument("--brand", required=True, choices=sorted(BRANDS))
ap.add_argument("apk")
a = ap.parse_args()
m = manifest_info(a.apk)
p = Path("data/bank_registry.json")
reg = json.loads(p.read_text()) if p.exists() else {"banks": {}}
lst = reg["banks"].setdefault(a.brand, [])
for c in m["certificates"]:
    e = {"package": m["package"], "app_name": m["app_name"], "version": m["version_name"], "sha256": c["sha256"]}
    if not any(x["package"] == e["package"] and x["sha256"] == e["sha256"] for x in lst):
        lst.append(e)
p.write_text(json.dumps(reg, indent=2))
print("registered", a.brand, m["package"], m["app_name"], [c["sha256"][:16] for c in m["certificates"]])

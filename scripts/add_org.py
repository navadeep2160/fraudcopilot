"""Record an organisation's official domains after you verified them on its own website.
python scripts/add_org.py --name "State Bank of India" --domain example.in --source https://official-page-you-used"""
import argparse, json
from datetime import date
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("--name", required=True)
ap.add_argument("--domain", action="append", required=True)
ap.add_argument("--source", required=True, help="the official page where you read the domain")
a = ap.parse_args()
p = Path("data/official_domains.json")
reg = json.loads(p.read_text()) if p.exists() else {"organisations": {}}
rec = reg["organisations"].setdefault(a.name, {"domains": []})
for d in a.domain:
    d = d.lower().strip().removeprefix("https://").removeprefix("http://").removeprefix("www.").strip("/")
    if d not in rec["domains"]:
        rec["domains"].append(d)
rec["source"], rec["verified"] = a.source, date.today().isoformat()
p.parent.mkdir(exist_ok=True)
p.write_text(json.dumps(reg, indent=2))
print("registered", a.name, rec["domains"])

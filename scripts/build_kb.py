"""Rebuild knowledge/attack_techniques.json from the official MITRE ATT&CK Mobile data, and validate the knowledge base.
python scripts/build_kb.py            (downloads the data)
python scripts/build_kb.py file.json  (uses a local copy)"""
import json, re, sys, urllib.request
from datetime import date
from pathlib import Path

KB = Path("knowledge")
URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/mobile-attack/mobile-attack.json"
STATUSES = {"report-backed", "partly report-backed", "technique-defined", "informational", "unsourced"}


def first_sentence(text):
    text = re.sub(r"\(Citation:[^)]*\)", "", text)
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text.split(". ")[0].rstrip(".") + "."


def main():
    claims = json.loads((KB / "claims.json").read_text())
    sources = json.loads((KB / "sources.json").read_text())
    inds = json.loads((KB / "iocs.json").read_text())["indicators"]
    errors = []
    ids = sorted({a["id"] for c in claims.values() for a in c["attack"]})
    data = json.loads(Path(sys.argv[1]).read_text()) if len(sys.argv) > 1 else json.load(urllib.request.urlopen(URL))
    by, coll = {}, {}
    for o in data["objects"]:
        if o.get("type") == "attack-pattern" and not o.get("revoked") and not o.get("x_mitre_deprecated"):
            for r in o.get("external_references", []):
                if r.get("source_name") == "mitre-attack":
                    by[r["external_id"]] = o
        if o.get("type") == "x-mitre-collection":
            coll = o
    techniques = {}
    for t in ids:
        if t not in by:
            errors.append(f"ATT&CK technique {t} does not exist in the current data")
            continue
        o = by[t]
        techniques[t] = {"name": o["name"], "url": "https://attack.mitre.org/techniques/" + t.replace(".", "/") + "/", "summary": first_sentence(o["description"])}
    for cid, c in claims.items():
        if c["status"] not in STATUSES:
            errors.append(f"claim {cid}: unknown status {c['status']}")
        if c["status"] in ("report-backed", "partly report-backed") and not c["evidence"]:
            errors.append(f"claim {cid}: marked {c['status']} but cites no source")
        for e in c["evidence"]:
            if e["source"] not in sources:
                errors.append(f"claim {cid}: unknown source {e['source']}")
    for i in inds:
        if i["source"] not in sources:
            errors.append(f"{i['id']}: unknown source {i['source']}")
        if i["type"] == "sha256" and not re.fullmatch(r"[0-9a-f]{64}", i["value"]):
            errors.append(f"{i['id']}: bad sha256")
        if i["type"] == "cert_sha256" and not re.fullmatch(r"[0-9a-f]{64}", i["value"]):
            errors.append(f"{i['id']}: bad certificate sha256")
        if i["type"] == "cert_sha1" and not re.fullmatch(r"[0-9a-f]{40}", i["value"]):
            errors.append(f"{i['id']}: bad certificate sha1")
    if errors:
        print("KNOWLEDGE BASE ERRORS:")
        for e in errors:
            print(" -", e)
        sys.exit(1)
    out = {"source": {"name": "MITRE ATT&CK for Mobile", "version": coll.get("x_mitre_version"), "modified": coll.get("modified"),
                      "retrieved": date.today().isoformat(), "licence_note": "MITRE ATT&CK content is used with attribution to MITRE."}, "techniques": techniques}
    (KB / "attack_techniques.json").write_text(json.dumps(out, indent=2, ensure_ascii=False))
    print(f"OK: {len(claims)} claims, {len(techniques)} ATT&CK techniques (v{out['source']['version']}), {len(inds)} indicators, {len(sources)} sources")


main()

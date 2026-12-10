"""List finding codes that appear in saved reports but have no knowledge-base entry. Exit code 1 if any are missing."""
import glob, json, sys
claims = set(json.load(open("knowledge/claims.json")))
seen = {}
for f in glob.glob("reports/investigations/*/evidence.json"):
    for e in json.load(open(f)):
        for k in (e.get("supports") or "").split(","):
            if k.strip():
                seen.setdefault(k.strip(), set()).add(e["type"])
missing = sorted(set(seen) - claims)
print(f"{len(set(seen) & claims)} of {len(seen)} codes in your reports are covered")
for k in missing:
    print("  missing:", k, sorted(seen[k]))
sys.exit(1 if missing else 0)

"""Print what the knowledge base contains and how well each detection is sourced."""
import json
from pathlib import Path
from collections import Counter
KB = Path("knowledge")
claims = json.loads((KB / "claims.json").read_text())
sources = json.loads((KB / "sources.json").read_text())
inds = json.loads((KB / "iocs.json").read_text())["indicators"]
att = json.loads((KB / "attack_techniques.json").read_text())
print(f"ATT&CK Mobile v{att['source']['version']} (modified {att['source']['modified'][:10]})\n")
print(f"{'claim':22} {'status':22} {'ATT&CK':28} sources")
for k, c in claims.items():
    print(f"{k:22} {c['status']:22} {', '.join(a['id'] for a in c['attack']) or '-':28} {len(c['evidence'])}")
print("\nStatus counts:", dict(Counter(c["status"] for c in claims.values())))
print("Indicators by source:", dict(Counter(sources[i["source"]]["publisher"] + " " + sources[i["source"]]["date"] for i in inds)))
print("Sources:")
for k, s in sources.items():
    print(f"  {k:20} {s['date']:10} read: {s['read']}")

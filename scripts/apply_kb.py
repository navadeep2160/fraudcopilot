"""Connect the knowledge base to the investigation code. Run once from the project root, then run the tests."""
from pathlib import Path


def swap(path, old, new):
    p = Path(path)
    s = p.read_text()
    assert s.count(old) == 1, "not found exactly once in " + path + ": " + old
    p.write_text(s.replace(old, new))


inv = "src/fraudcopilot/re/investigate.py"
swap(inv, "from . import tools, codescan, iocs, identity", "from . import tools, codescan, iocs, identity\nfrom .. import kb")
swap(inv, '            exp = e.get(ANS + "exported")\n',
     '            cats = [c.get(ANS + "name") for f in e.iter("intent-filter") for c in f.iter("category") if c.get(ANS + "name")]\n            exp = e.get(ANS + "exported")\n')
swap(inv, '"permission": e.get(ANS + "permission"), "actions": actions})', '"permission": e.get(ANS + "permission"), "actions": actions, "categories": cats})')
swap(inv, '"sha256": c.sha256_fingerprint.replace(" ", "").lower()})',
     '"sha256": c.sha256_fingerprint.replace(" ", "").lower(), "sha1": (getattr(c, "sha1_fingerprint", "") or "").replace(" ", "").lower()})')
swap(inv, "    r = fuse(store,", '''    if it.ok:
        try:
            for ev in kb.manifest_findings(manifest) + kb.asset_findings(it.quarantine_path) + kb.ioc_matches(manifest, it.sha256, it.quarantine_path):
                store.add("static", ev["type"], ev["value"], location=ev["location"], points=ev["points"], supports=ev["supports"], note=ev["note"])
        except Exception as e:
            store.add("rule", "failure", "Knowledge-base checks failed: " + type(e).__name__, location="kb")
    r = fuse(store,''')
swap(inv, '    L += ["", "---", "*Static analysis only.', '    L += kb.render_references(p["evidence"])\n    L += ["", "---", "*Static analysis only.')

cs = Path("src/fraudcopilot/re/codescan.py")
cs.write_text(cs.read_text() + r'''

# --- Rule from the Party report: installing apps while naming the Play Store package ---
BEHAVIORS["play_store_pkg"] = [r'"com\.android\.vending"']
CHAINS.append(("installer_spoofing", {"play_store_pkg", "install_packages"}, 20,
               "names the Play Store package and installs packages in the same class", "installer_spoofing"))
_COMPILED = {k: re.compile("|".join(v)) for k, v in BEHAVIORS.items()}
''')
print("knowledge base connected")

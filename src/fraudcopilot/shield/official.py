"""Offline, source-attributed organisation and domain comparisons."""
import json
from pathlib import Path
import re
import unicodedata

DIRECTORY = Path(__file__).resolve().parents[3] / "knowledge" / "official_india.json"
BANK_CIRCULAR = "https://www.rbi.org.in/scripts/NotificationUser.aspx?Id=12837"


def load_registry(path):
    p = Path(path) if path else DIRECTORY
    if p.exists():
        return json.loads(p.read_text(encoding="utf-8"))["organisations"]
    return {}


def aliases(name, record):
    return [name, *record.get("aliases", [])]


def belongs(host, domains):
    return any(host == d or host.endswith("." + d) for d in domains)


def mixed(label):
    scripts = {unicodedata.name(c, "").split(" ")[0] for c in label if c.isalpha()}
    return "LATIN" in scripts and bool(scripts & {"GREEK", "CYRILLIC"})


def one_edit(a, b):
    if abs(len(a)-len(b)) > 1 or a == b:
        return False
    if len(a) == len(b):
        return sum(c != d for c, d in zip(a, b)) == 1
    short, long = (a,b) if len(a)<len(b) else (b,a)
    i=next((i for i in range(len(short)) if short[i] != long[i]),len(short))
    return short[i:] == long[i+1:]


def cite(record):
    return {"source":record.get("source",""), "checked_on":record.get("verified"), "reviewer":record.get("reviewer")}


def findings(host, registry):
    out = []
    ascii_host=host.rstrip(".").lower()
    for name, rec in registry.items():
        ds=rec["domains"]
        terms={a.lower().replace(" ","") for a in aliases(name,rec) if a.isascii() and len(a)>=3}
        if belongs(ascii_host, ds):
            out.append(dict(severity="info",code="official",text=f"Host belongs to a domain listed for {name}.",**cite(rec)))
            continue
        if any(t in ascii_host.replace("-","").replace(".","") for t in terms):
            out.append(dict(severity="warning",code="brand",text=f"The address uses the name of {name} outside its listed domains.",**cite(rec)))
        if any(one_edit(label,t) for label in ascii_host.split(".") for t in terms if len(t)>=4):
            out.append(dict(severity="warning",code="lookalike",text=f"A host label is one character edit from a name used by {name}.",**cite(rec)))
    return out


def mentioned(text, name, record):
    return any(re.search(r"(?<!\w)"+re.escape(a)+r"(?!\w)",text,re.I) for a in aliases(name,record))

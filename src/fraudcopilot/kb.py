"""Knowledge base: sourced explanations, ATT&CK links and published indicators behind the findings in a report.
Data lives in knowledge/*.json (sources, claims, indicators, ATT&CK techniques); this module only reads it.
Point weights are provisional: they have not been validated on labelled samples."""
import json, os, re, unicodedata, zipfile
from pathlib import Path

INVISIBLE_EXTRA = {"\u2800", "\u3164", "\u00ad"}
POINTS = {"sha256": 60, "package": 30, "package_prefix": 30, "component": 30, "cert_sha256": 25, "cert_sha1": 25, "string": 35, "asset_name": 25}
WEAK_POINTS = 10


def kb_dir():
    return Path(os.environ.get("FC_KB_DIR") or Path(__file__).resolve().parents[2] / "knowledge")


def _load(name, default):
    p = kb_dir() / name
    return json.loads(p.read_text()) if p.exists() else default


def claims():
    return _load("claims.json", {})


def sources():
    return _load("sources.json", {})


def attack():
    return _load("attack_techniques.json", {"source": {}, "techniques": {}})


def indicators():
    items = list(_load("iocs.json", {"indicators": []})["indicators"])
    extra = os.environ.get("FC_KB_EXTRA_IOCS")
    if extra and Path(extra).exists():
        items += json.loads(Path(extra).read_text())["indicators"]
    return items


def _zip(path):
    z = zipfile.ZipFile(path)
    for i in z.infolist():
        i.flag_bits &= ~0x1
    return z


def _f(value, location, points, supports, note, typ="rule_hit"):
    return {"type": typ, "value": value, "location": location, "points": points, "supports": supports, "note": note}


def manifest_findings(m):
    out = []
    label = m.get("app_name") or ""
    inv = [c for c in label if unicodedata.category(c) == "Cf" or c in INVISIBLE_EXTRA]
    if inv:
        out.append(_f(f"App name contains {len(inv)} invisible character(s)", "manifest", 20, "label_obfuscation",
                      "The Party report describes a dropper label padded with invisible characters."))
    perms = set(m.get("permissions", []))
    comps = m.get("components", {})
    vpn = [c["name"] for c in comps.get("services", []) if c.get("permission") == "android.permission.BIND_VPN_SERVICE"]
    if vpn and "android.permission.REQUEST_INSTALL_PACKAGES" in perms:
        out.append(_f(f"VPN service ({vpn[0]}) in an app that can install packages", "manifest", 15, "defense_evasion",
                      "Reported droppers run a local VPN while installing. Legitimate VPN apps rarely request install permission."))
    acts = comps.get("activities", [])
    if acts and all("categories" in a for a in acts) and perms & {"android.permission.READ_SMS", "android.permission.RECEIVE_SMS"}:
        if not any("android.intent.category.LAUNCHER" in a["categories"] for a in acts):
            out.append(_f("No launcher entry although the app can read SMS", "manifest", 15, "hidden_app",
                          "Reported trojans have no launcher icon. Some legitimate background apps have none either."))
    return out


def asset_findings(apk_path):
    out = []
    with _zip(apk_path) as z:
        for i in z.infolist():
            n = i.filename.lower()
            if n.startswith("assets/") and n.endswith((".html", ".htm")) and 0 < i.file_size < 2_000_000:
                t = z.read(i).decode("utf-8", "ignore").lower()
                hits = [k for k in ("update available", "preparing application", "critical security", "reviews") if k in t]
                if "google play" in t and hits:
                    out.append(_f(f"{i.filename} imitates a Google Play screen ({', '.join(hits)})", i.filename, 20, "fake_store_ui",
                                  "The Card-Service report describes a dropper with a fake Google Play update screen. Some legitimate apps show Play links in web assets."))
    return out


def ioc_matches(manifest, sha256, apk_path=None):
    src = sources()
    inds = indicators()
    certs256 = {c.get("sha256", "").lower() for c in manifest.get("certificates", [])}
    certs1 = {c.get("sha1", "").lower() for c in manifest.get("certificates", [])}
    pkg = manifest.get("package") or ""
    comps = [c.get("name") or "" for v in manifest.get("components", {}).values() for c in v]
    names, blobs = [], []
    if apk_path:
        with _zip(apk_path) as z:
            names = z.namelist()
            wanted = [i["value"].encode() for i in inds if i["type"] == "string"]
            for i in z.infolist():
                n = i.filename
                if i.file_size < 30_000_000 and (n.endswith(".dex") or n == "resources.arsc" or n.startswith("assets/")):
                    blobs.append((n, z.read(i)))
    out = []
    for ind in inds:
        t, v = ind["type"], ind["value"]
        where = None
        if t == "sha256" and (sha256 or "").lower() == v:
            where = "apk hash"
        elif t == "cert_sha256" and v in certs256:
            where = "signing certificate"
        elif t == "cert_sha1" and v in certs1:
            where = "signing certificate"
        elif t == "package" and pkg == v:
            where = "manifest"
        elif t == "package_prefix" and pkg.startswith(v):
            where = "manifest"
        elif t == "component" and any(v in c for c in comps):
            where = "manifest"
        elif t == "asset_name" and any(n.rsplit("/", 1)[-1] == v for n in names):
            where = next(n for n in names if n.rsplit("/", 1)[-1] == v)
        elif t == "string":
            enc = v.encode()
            hit = next((n for n, b in blobs if enc in b), None)
            if hit:
                where = hit
        if where:
            s = src.get(ind["source"]) or ind.get("source_info", {})
            pts = WEAK_POINTS if ind.get("weak") else POINTS.get(t, 20)
            shown = v if len(v) <= 48 else v[:45] + "..."
            out.append(_f(f"Matches a published indicator ({t}: {shown}): {ind['context']}. Source: {s.get('publisher', '?')}, {s.get('date', '?')}", where, pts, "ioc_match",
                          ind.get("note") or "Exact match to an indicator published in a threat report. Reported indicators age quickly."))
    return out


def references(evidence):
    cl, att = claims(), attack()
    seen, missing = {}, {}
    for e in evidence:
        for key in [k.strip() for k in (e.get("supports") or "").split(",") if k.strip()]:
            (seen if key in cl else missing).setdefault(key, []).append(e["id"])
    return seen, missing, cl, att


def render_references(evidence):
    seen, missing, cl, att = references(evidence)
    if not seen and not missing:
        return []
    src, tech = sources(), att.get("techniques", {})
    L = ["", "## Knowledge-base references", "",
         "Each finding below is linked to the published material behind it. Point weights are provisional and have not been validated on labelled samples.", ""]
    for key, ids in seen.items():
        c = cl[key]
        L += [f"### {c['title']} (`{key}`) - {c['status']}", "", f"- Evidence: {', '.join(ids)}", f"- Meaning: {c['plain']}"]
        for a in c.get("attack", []):
            t = tech.get(a["id"])
            if t:
                L.append(f"- ATT&CK Mobile v{att['source'].get('version', '?')}: [{a['id']} {t['name']}]({t['url']}) ({a['basis']})")
        for e in c.get("evidence", []):
            s = src.get(e["source"], {})
            L.append(f"- Source: {s.get('publisher', '?')}, \"{s.get('title', e['source'])}\" ({s.get('date', '?')}, read: {s.get('read', '?')}): {e['note']}")
        if not c.get("evidence"):
            L.append("- Source: none read for this finding.")
        L.append("")
    if missing:
        L += ["### Findings without a knowledge-base entry", ""] + [f"- `{k}`: {', '.join(v)}" for k, v in missing.items()] + [""]
    return L

"""Lexical checks on a web address. These are warning signs, not a verdict: no result here means 'safe'.
Brand checks use data/official_domains.json, which holds only domains you verified yourself (with source and date)."""
import ipaddress, json, re
from pathlib import Path
from urllib.parse import urlsplit

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc"}
REGISTRY = "data/official_domains.json"


def _f(sev, code, text):
    return {"severity": sev, "code": code, "text": text}


def load_registry(path=REGISTRY):
    p = Path(path)
    return json.loads(p.read_text()).get("organisations", {}) if p.exists() else {}


def check(url: str, registry_path=REGISTRY) -> dict:
    url = (url or "").strip()
    u = urlsplit(url if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url) else "http://" + url)
    host = (u.hostname or "").lower()
    findings = []
    if not host:
        return {"kind": "url", "status": "MALFORMED", "host": "", "findings": [_f("malformed", "host", "No host name found")]}
    if u.scheme == "http":
        findings.append(_f("warning", "http", "Not encrypted (http)"))
    try:
        ipaddress.ip_address(host)
        findings.append(_f("warning", "ip_host", "The address uses a raw IP number instead of a name"))
    except ValueError:
        pass
    if "xn--" in host:
        findings.append(_f("warning", "punycode", "The host name uses punycode, which can imitate another name"))
    if any(ord(c) > 127 for c in host):
        findings.append(_f("warning", "non_ascii", "The host name contains non-English letters"))
    if host in SHORTENERS:
        findings.append(_f("warning", "shortener", "A link shortener hides the real destination"))
    if "@" in u.netloc:
        findings.append(_f("warning", "userinfo", "The address contains '@', which can disguise the real host"))
    if host.count(".") >= 4:
        findings.append(_f("info", "subdomains", "Many subdomain levels"))
    if len(url) > 200:
        findings.append(_f("info", "long", "Very long address"))
    reg = load_registry(registry_path)
    for org, rec in reg.items():
        official = [d.lower() for d in rec.get("domains", [])]
        on_official = any(host == d or host.endswith("." + d) for d in official)
        token = org.lower().replace(" ", "")
        if on_official:
            findings.append(_f("info", "official", f"Host matches a domain registered for {org} (source: {rec.get('source', 'unknown')})"))
        elif token and token in host.replace("-", "").replace(".", ""):
            findings.append(_f("warning", "brand", f"The host name contains '{org}' but is not a registered {org} domain"))
    sev = {f["severity"] for f in findings}
    return {"kind": "url", "status": "MALFORMED" if "malformed" in sev else ("CHECK_CAREFULLY" if "warning" in sev else "NO_WARNING_SIGNS"),
            "host": host, "findings": findings}

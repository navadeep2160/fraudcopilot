"""Lexical checks on a web address. These are warning signs, not a verdict: no result here means 'safe'.
Brand checks use data/official_domains.json, which holds only domains you verified yourself (with source and date)."""
import ipaddress, re
from . import official
from pathlib import Path
from urllib.parse import urlsplit

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc"}
REGISTRY = official.DIRECTORY


def _f(sev, code, text):
    return {"severity": sev, "code": code, "text": text}


def load_registry(path=REGISTRY):
    return official.load_registry(path)


def check(url: str, registry_path=REGISTRY) -> dict:
    url = (url or "").strip()
    try:
        u = urlsplit(url if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url) else "http://" + url)
        host = (u.hostname or "").lower().rstrip(".")
    except ValueError:
        return {"kind": "url", "status":"MALFORMED", "host":"", "findings":[_f("malformed","host","Invalid host syntax")]}
    findings = []
    if u.scheme not in {"http", "https"}:
        return {"kind": "url", "status": "MALFORMED", "host": host,
                "findings": [_f("malformed", "scheme", "Only HTTP and HTTPS addresses can be assessed")]}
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
    labels = host.split(".")
    decoded = []
    for label in labels:
        try:
            decoded.append(label.encode("ascii").decode("idna") if label.startswith("xn--") else label)
        except (UnicodeError, ValueError):
            decoded.append(label)
    if any(official.mixed(label) for label in decoded):
        findings.append(_f("warning", "mixed_script", "A host label mixes Latin and look-alike letters from another script."))
    findings.extend(official.findings(host, reg))
    sev = {f["severity"] for f in findings}
    return {"kind": "url", "status": "MALFORMED" if "malformed" in sev else ("CHECK_CAREFULLY" if "warning" in sev else "NO_WARNING_SIGNS"),
            "host": host, "findings": findings}

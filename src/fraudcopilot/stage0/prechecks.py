"""Stage 0: pre-download checks from a link and/or message text. No APK needed. Passive only (no fetching).
All point values are HEURISTIC starting points: tune on data, then replace with LR / calibrated boosting."""
from __future__ import annotations
import math, re
from urllib.parse import urlparse
from ..evidence import EvidenceStore

MULTI_SUFFIX = {"co.in", "gov.in", "nic.in", "org.in", "net.in", "ac.in", "res.in", "edu.in", "co.uk", "com.au"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "cutt.ly", "rb.gy", "is.gd", "goo.gl", "shorturl.at", "tiny.cc"}
RISKY_TLDS = {"xyz", "top", "icu", "click", "shop", "site", "online", "live", "vip", "cyou", "buzz", "cfd", "sbs"}
LURE_TOKENS = {"challan", "kyc", "refund", "cashback", "bonus", "reward", "invitation", "wedding", "gas", "bill",
               "update", "verify", "blocked", "suspend", "lottery", "offer", "claim"}
URGENCY = {"urgent", "immediately", "within 24", "last date", "final notice", "avoid fine", "blocked", "suspended", "expire"}

# STARTER knowledge base. VERIFY every entry from the primary source before relying on it. Grow it to your M-D KB.
OFFICIAL_KB = {
    "RTO / e-challan": {"keywords": ["rto", "challan", "parivahan", "vahan", "traffic"], "brand_tokens": ["parivahan", "echallan", "rto", "vahan"], "domains": {"parivahan.gov.in"}},
    "SBI": {"keywords": ["sbi", "state bank"], "brand_tokens": ["sbi"], "domains": {"sbi.co.in", "onlinesbi.sbi"}},
    "HDFC Bank": {"keywords": ["hdfc"], "brand_tokens": ["hdfc"], "domains": {"hdfcbank.com"}},
    "ICICI Bank": {"keywords": ["icici"], "brand_tokens": ["icici"], "domains": {"icicibank.com"}},
    "Axis Bank": {"keywords": ["axis bank"], "brand_tokens": ["axisbank"], "domains": {"axisbank.com"}},
    "Income Tax": {"keywords": ["income tax", "itr", "pan "], "brand_tokens": ["incometax"], "domains": {"incometax.gov.in"}},
    "UIDAI / Aadhaar": {"keywords": ["aadhaar", "aadhar", "uidai"], "brand_tokens": ["uidai", "aadhaar"], "domains": {"uidai.gov.in"}},
    "NPCI / UPI": {"keywords": ["npci", "bhim"], "brand_tokens": ["npci", "bhim"], "domains": {"npci.org.in"}},
    "Paytm": {"keywords": ["paytm"], "brand_tokens": ["paytm"], "domains": {"paytm.com"}},
    "PhonePe": {"keywords": ["phonepe"], "brand_tokens": ["phonepe"], "domains": {"phonepe.com"}},
}
URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"']+|\b[a-z0-9-]+(?:\.[a-z0-9-]+)+/[^\s]*\.apk\b", re.I)
APK_NAME_RE = re.compile(r"[\w\-. ]{1,60}\.apk\b", re.I)


def shannon(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in (s.count(ch) for ch in set(s)))


def levenshtein(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def registrable(host: str) -> tuple[str, str]:
    """Return (registrable_domain, suffix). Offline heuristic; swap for tldextract later."""
    parts = host.lower().strip(".").split(".")
    if len(parts) < 2:
        return host, ""
    if ".".join(parts[-2:]) in MULTI_SUFFIX and len(parts) >= 3:
        return ".".join(parts[-3:]), ".".join(parts[-2:])
    return ".".join(parts[-2:]), parts[-1]


def analyse_url(url: str, store: EvidenceStore, claimed: set[str] | None = None) -> dict:
    u = url if "://" in url else "http://" + url
    p = urlparse(u)
    host = (p.hostname or "").lower()
    reg, suffix = registrable(host)
    loc = f"url:{url[:80]}"
    feats = {"url": url, "host": host, "registrable": reg}

    def add(type_, value, pts, supports="", note="", source="rule", **kw):
        store.add(source, type_, value, location=loc, points=pts, supports=supports, note=note, **kw)

    if p.path.lower().endswith(".apk"):
        add("channel", "Direct .apk download link", 30, "apk_sideload_link",
            "No official body sends an APK via link/chat; Play Store checks never see this file.")
    if reg in SHORTENERS:
        add("url", f"URL shortener ({reg}) hides destination", 10)
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        add("domain", "Raw IP address as host", 20)
    if "xn--" in host:
        add("domain", "Punycode (possible look-alike characters) in host", 15)
    if u.startswith("http://"):
        add("url", "No HTTPS", 8)
    if "@" in (p.netloc or ""):
        add("url", "'@' in URL (can disguise real host)", 10)
    if suffix.split(".")[-1] in RISKY_TLDS:
        add("domain", f"Frequently abused TLD .{suffix}", 8, note="Weak signal; tune on data.")
    label = reg.split(".")[0]
    if host.count("-") >= 3:
        add("domain", "Many hyphens in host", 8)
    if len(label) >= 8 and shannon(label) > 3.5:
        add("domain", f"High-entropy domain name '{label}'", 8, note="Possible generated domain.")
    toks = [t for t in LURE_TOKENS if t in host or t in p.path.lower()]
    if toks:
        add("lure", f"Lure words in URL: {sorted(toks)}", min(15, 5 * len(toks)))

    # claim vs domain (official-source verifier, starter KB)
    for entity, kb in OFFICIAL_KB.items():
        in_domain = any(t in host for t in kb["brand_tokens"])
        close = any(0 < levenshtein(label, d.split(".")[0]) <= 2 and len(label) >= 5 for d in kb["domains"])
        is_official = reg in kb["domains"] or any(host.endswith("." + d) for d in kb["domains"])
        claimed_here = bool(claimed and entity in claimed)
        if is_official:
            continue
        if in_domain or close or claimed_here:
            why = "look-alike of" if (in_domain or close) else "claimed sender does not match link domain for"
            add("kb_conflict", f"Domain '{reg}' is not an official domain; {why} {entity}", 35, "claim_domain_mismatch",
                f"Official domains in KB: {sorted(kb['domains'])}", source="kb")
    feats["registrable"] = reg
    store.add("rule", "domain", f"Domain age / TLS age / hosting reuse: unknown (passive check not run)", location=loc,
              points=0, confidence=0.5, note="TODO(S-stage0): add WHOIS/CT/feed lookups.")
    return feats


def analyse_text(text: str, store: EvidenceStore) -> set[str]:
    t = text.lower()
    claimed = {e for e, kb in OFFICIAL_KB.items() if any(k in t for k in kb["keywords"])}
    for name in set(m.group(0).strip() for m in APK_NAME_RE.finditer(text)):
        store.add("rule", "channel", f"APK file named in message: '{name}'", location="message text", points=20,
                  supports="apk_in_chat", note="No official organisation distributes APKs through chat apps.")
    urg = [w for w in URGENCY if w in t]
    if urg:
        store.add("rule", "lure", f"Urgency/threat wording: {urg}", location="message text", points=min(15, 5 * len(urg)))
    lures = [w for w in LURE_TOKENS if w in t]
    if lures:
        store.add("rule", "lure", f"Lure theme words: {sorted(lures)}", location="message text", points=min(10, 3 * len(lures)))
    return claimed


def run_stage0(text_or_url: str, store: EvidenceStore) -> list[dict]:
    claimed = analyse_text(text_or_url, store)
    urls = [m.group(0).rstrip(".,)") for m in URL_RE.finditer(text_or_url)]
    if not urls and " " not in text_or_url.strip() and "." in text_or_url:
        urls = [text_or_url.strip()]
    return [analyse_url(u, store, claimed) for u in urls]

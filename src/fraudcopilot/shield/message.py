"""Check an SMS or chat message against known scam patterns. A fixed-rule first version: it explains why, and never calls a message safe.
Strong signals mean the text matches a recognised scam pattern. Soft signals are common in real messages too."""
import re, unicodedata
from . import upi, urlcheck, official

ZERO_WIDTH = re.compile("[\u200b-\u200f\u2060\ufeff]")
URL = re.compile(r"(?:https?://|www\.)[^\s<>\"']+|\b(?:bit\.ly|tinyurl\.com|t\.co|is\.gd|cutt\.ly|rb\.gy)/\S+", re.I)
UPI_LINK = re.compile(r"upi://\S+", re.I)
OTP_ASK = re.compile(r"\b(?:share|send|tell|give|forward|provide|reply with|batao|bataiye|bhejo)\b[^.\n]{0,25}\botp\b", re.I)
NEGATION = re.compile(r"(?:do not|don't|dont|never|not)\s+(?:\w+\s+){0,3}$", re.I)
REMOTE = re.compile(r"anydesk|team ?viewer|quick ?support|rustdesk|ultra ?viewer", re.I)
AUTHORITY = re.compile(r"digital arrest|\bcbi\b|narcotics|customs|enforcement directorate|\bed\b|police|cyber ?crime", re.I)
AUTH_THREAT = re.compile(r"arrest|warrant|\bcase\b|parcel|money laundering|aadhaar", re.I)
URGENT = re.compile(r"account.{0,30}(?:blocked|suspended|deactivated|closed|frozen)|kyc.{0,20}(?:expired|pending|update|verify)|"
                    r"(?:within|in)\s+\d+\s*(?:hours|hrs|minutes|mins)|last warning", re.I)
CALLBACK = re.compile(r"(?:call|contact|whatsapp)[^.\n]{0,25}(?:\+?91[\s-]?)?\d{10}|\b1800[\s-]?\d{3}[\s-]?\d{3,4}\b", re.I)
APK_WORD = re.compile(r"(?:download|install)[^.\n]{0,30}\b(?:app|apk)\b", re.I)
NOTICE = "This checks the text for known scam patterns only. Use the number on your card or your bank's own app, not details from the message."


def _f(sev, code, text, evidence=""):
    return {"severity": sev, "code": code, "text": text, "evidence": evidence[:80]}


def _mixed_script(token):
    scripts = {unicodedata.name(c, "X").split()[0] for c in token if c.isalpha()}
    return "LATIN" in scripts and bool(scripts & {"CYRILLIC", "GREEK"})


def check(message: str, registry_path=urlcheck.REGISTRY) -> dict:
    raw = message or ""
    findings = []
    if ZERO_WIDTH.search(raw):
        findings.append(_f("soft", "hidden_chars", "Contains invisible characters, sometimes used to hide words from filters"))
    text = unicodedata.normalize("NFKC", ZERO_WIDTH.sub("", raw))
    for tok in text.split():
        if _mixed_script(tok):
            findings.append(_f("soft", "mixed_script", "A word mixes Latin letters with look-alike letters from another alphabet", tok))
            break
    for m in OTP_ASK.finditer(text):
        if not NEGATION.search(text[max(0, m.start() - 25):m.start()]):
            findings.append(_f("strong", "otp_request", "Asks you to share or send an OTP. Banks never ask for it", m.group()))
            break
    local_otp = re.search(r"(?:OTP|ओटीपी|ఓటీపీ)\s+(?:(?:को|मुझे|हमें|నాకు|మాకు)\s+)?(?:भेजें|भेजो|बताएं|बताइए|పంపండి|చెప్పండి)", text, re.I)
    if local_otp:
        tail = text[local_otp.end():local_otp.end()+14]
        if not re.match(r"\s*(?:नहीं|मत|వద్దు)", tail):
            findings.append(_f("strong", "otp_request", "Asks the recipient to send or disclose an OTP.", local_otp.group()))
    m = REMOTE.search(text)
    if m:
        findings.append(_f("strong", "remote_access", "Mentions a remote-control app. Scammers use these to see your screen and approve payments", m.group()))
    a, t = AUTHORITY.search(text), AUTH_THREAT.search(text)
    if a and t:
        findings.append(_f("strong", "authority_threat", "Claims an authority has a case or arrest against you. Real agencies do not demand money by message", a.group()))
    m = URGENT.search(text)
    if m:
        findings.append(_f("soft", "urgency", "Warns of blocking or a deadline. Real banks send KYC reminders too: check in the official app, not through a link", m.group()))
    m = CALLBACK.search(text)
    if m:
        findings.append(_f("soft", "callback", "Asks you to call or message a number in the text", m.group()))
    urls = [u.rstrip(".,;)") for u in URL.findall(text)]
    links = []
    for u in urls:
        r = urlcheck.check(u, registry_path)
        links.append({"url": u, "host": r["host"], "status": r["status"], "findings": r["findings"]})
        if u.lower().split("?")[0].endswith(".apk"):
            findings.append(_f("strong", "apk_link", "Links directly to an APK file. Installing apps from a link is how most banking trojans spread", u))
        for f in r["findings"]:
            if f["severity"] == "warning":
                item = _f("soft", "link_" + f["code"], "Link: " + f["text"], u)
                item.update({k: f[k] for k in ("source", "checked_on", "reviewer") if k in f})
                findings.append(item)
    sender_text = URL.sub(" ", text)
    for org, rec in urlcheck.load_registry(registry_path).items():
        if urls and official.mentioned(sender_text, org, rec):
            for link in links:
                u, host = link["url"], link["host"]
                if not host:
                    continue
                if official.belongs(host, rec["domains"]):
                    continue
                item = _f("soft", "brand_link_mismatch", f"Mentions {org} and links outside the domains listed for it ({host}).", u)
                item.update(official.cite(rec))
                if rec.get("bank") and not host.endswith(".bank.in"):
                    item["policy_source"] = official.BANK_CIRCULAR
                findings.append(item)
    if urls and APK_WORD.search(text) and not any(f["code"] == "apk_link" for f in findings):
        findings.append(_f("soft", "install_request", "Asks you to download or install an app", APK_WORD.search(text).group()))
    pays = []
    for u in UPI_LINK.findall(text):
        r = upi.explain(u)
        pays.append(r)
        if r["status"] != "WELL_FORMED":
            findings.append(_f("soft", "upi_" + r["status"].lower(), "Contains a UPI payment link with warnings", u))
    strong = [f for f in findings if f["severity"] == "strong"]
    soft = [f for f in findings if f["severity"] == "soft"]
    if strong or (urls and len(soft) >= 2):
        status = "MATCHES_SCAM_PATTERNS"
    elif soft:
        status = "CHECK_CAREFULLY"
    else:
        status = "NO_WARNING_SIGNS"
    return {"status": status, "findings": findings, "links": links, "payments": pays, "notice": NOTICE}

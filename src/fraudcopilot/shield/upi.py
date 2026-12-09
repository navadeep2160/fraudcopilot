"""Explain a UPI payment link. We read what the link asks for; we cannot confirm who really receives the money.
Status is never 'safe': WELL_FORMED means only that the format is valid."""
import re, unicodedata
from decimal import Decimal, InvalidOperation
from urllib.parse import urlsplit, parse_qs

KNOWN = {"pa", "pn", "am", "cu", "tn", "mc", "tr", "tid", "url", "mode", "purpose", "orgid", "sign"}
VPA = re.compile(r"^[A-Za-z0-9._\-]{2,}@[A-Za-z][A-Za-z0-9]{1,63}$")
AMOUNT = re.compile(r"^\d+(\.\d{1,2})?$")
LURE = re.compile(r"refund|cashback|receive|prize|reward|claim|lottery", re.I)
URL_IN_TEXT = re.compile(r"https?://|www\.", re.I)
NOTICE = "Check the recipient name shown in your UPI app before entering your PIN. A valid format does not show who will receive the money."


def _f(sev, code, text):
    return {"severity": sev, "code": code, "text": text}


def _scripts(s):
    out = set()
    for ch in s:
        if ch.isalpha():
            out.add(unicodedata.name(ch, "UNKNOWN").split()[0])
    return out


def explain(payload: str) -> dict:
    payload = (payload or "").strip()
    findings, fields = [], {}
    u = urlsplit(payload)
    if u.scheme.lower() != "upi":
        return {"kind": "not_upi", "status": "MALFORMED", "fields": {}, "findings": [_f("malformed", "scheme", "This is not a upi:// link")], "notice": NOTICE}
    if u.netloc.lower() != "pay":
        findings.append(_f("warning", "action", f"Unrecognised UPI action '{u.netloc}': this tool only explains payment links (upi://pay)"))
    q = parse_qs(u.query, keep_blank_values=True)
    for k, v in q.items():
        if len(v) > 1 and k in KNOWN:
            findings.append(_f("warning", "duplicate", f"Parameter '{k}' appears {len(v)} times: an app may use a different value than you see"))
    fields = {k: v[0] for k, v in q.items()}
    pa = fields.get("pa", "")
    if not pa:
        findings.append(_f("malformed", "pa_missing", "No payee address (pa)"))
    elif not VPA.match(pa):
        findings.append(_f("malformed", "pa_format", f"Payee address '{pa}' is not in the form name@handle"))
    if not fields.get("pn"):
        findings.append(_f("warning", "pn_missing", "No payee name (pn) is shown, so you cannot compare it with the name in your app"))
    else:
        if len(_scripts(fields["pn"])) > 1:
            findings.append(_f("warning", "pn_scripts", "Payee name mixes writing systems, which can imitate another name"))
    am = fields.get("am")
    if am is None:
        findings.append(_f("info", "am_missing", "No amount is set: you will type the amount"))
    else:
        try:
            ok = bool(AMOUNT.match(am)) and Decimal(am) > 0
        except InvalidOperation:
            ok = False
        if not ok:
            findings.append(_f("malformed", "am_format", f"Amount '{am}' is not a positive number with at most two decimals"))
    cu = fields.get("cu")
    if cu is not None and cu.upper() != "INR":
        findings.append(_f("malformed", "cu", f"Currency '{cu}' is not INR"))
    tn = fields.get("tn", "")
    if URL_IN_TEXT.search(tn):
        findings.append(_f("warning", "tn_url", "The transaction note contains a web address"))
    if LURE.search(tn) or LURE.search(fields.get("pn", "")):
        findings.append(_f("warning", "lure", "The text talks about refunds, rewards or receiving money. Scanning or approving a payment link only sends money; you never need a PIN to receive it"))
    extra = sorted(set(fields) - KNOWN)
    if extra:
        findings.append(_f("info", "extra", "Unrecognised parameters: " + ", ".join(extra)))
    sev = {f["severity"] for f in findings}
    status = "MALFORMED" if "malformed" in sev else ("CHECK_CAREFULLY" if "warning" in sev else "WELL_FORMED")
    return {"kind": "upi_payment", "status": status, "fields": {k: fields.get(k) for k in ("pa", "pn", "am", "cu", "tn") if k in fields},
            "findings": findings, "notice": NOTICE}

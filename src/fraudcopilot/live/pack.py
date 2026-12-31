"""Transient, locally rendered reporting drafts with an attachment digest inventory."""

import base64
from datetime import datetime
import hashlib
import re
from fraudcopilot.shield.rbi import assess_case, rupees


def build(data):
    time = datetime.fromisoformat(data["incident_at"])
    if time.tzinfo is None:
        raise ValueError("Incident time must include timezone")
    amount = rupees(data["amount"])

    def field(name):
        s = data.get(name, "")
        if not isinstance(s, str) or len(s) > 200:
            raise ValueError("Invalid " + name)
        return s

    files = data.get("attachments", [])
    if not isinstance(files, list) or len(files) > 8:
        raise ValueError("Attachment count")
    inventory = []
    for item in files:
        name = item["name"]
        if not isinstance(name, str) or not name or len(name) > 100:
            raise ValueError("Attachment name")
        buf = base64.b64decode(item["content"], validate=True)
        digest = hashlib.sha256(buf).hexdigest()
        if item.get("sha256", digest) != digest:
            raise ValueError("Attachment changed")
        inventory.append({"name": name, "sha256": digest, "bytes": len(buf)})
    recovery = assess_case(
        dict(data.get("details", {}), transaction_date=time.date().isoformat())
    )
    apk_sha = field("apk_sha256").lower()
    if apk_sha and not re.fullmatch(r"[0-9a-f]{64}", apk_sha):
        raise ValueError("APK digest")
    messages = data.get("messages", [])
    if (
        not isinstance(messages, list)
        or len(messages) > 10
        or not all(isinstance(m, str) and len(m) <= 1000 for m in messages)
    ):
        raise ValueError("Message inventory")
    ref = field("reference")
    timeline = [
        {
            "time": time.isoformat(),
            "event": "Reported transaction",
            "amount_inr": str(amount),
            "reference": ref,
            "payee": field("payee"),
        }
    ]
    return {
        "timeline": timeline,
        "attachment_inventory": inventory,
        "apk_sha256": apk_sha or None,
        "messages": messages,
        "recovery": recovery,
        "drafts": [
            {
                "recipient": "Bank",
                "source": recovery.get(
                    "primary_source",
                    "https://www.rbi.org.in/scripts/complaintbank.aspx",
                ),
                "checked": "2026-12-30",
                "text": f"Please record a disputed transaction of INR {amount} on {time.date()}, reference {ref}. Please provide a complaint number.",
            },
            {
                "recipient": "National Cyber Crime Reporting Portal or 1930",
                "text": "Provide the time, amount, bank and reference above. Keep the acknowledgement.",
                "source": "https://cybercrime.gov.in/",
                "checked": "2026-12-30",
            },
            {
                "recipient": "Chakshu",
                "text": "For suspected fraud communications. Report an actual financial loss to the bank and national cybercrime channel.",
                "source": "https://sancharsaathi.gov.in/sfc/",
                "checked": "2026-12-30",
            },
        ],
    }

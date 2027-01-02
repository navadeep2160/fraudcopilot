"""Citizen-facing entry points. All destinations stay offline."""

from datetime import date
import os
import re
from . import message, qr, upi, urlcheck
from .learned import signal
from .listing_claim import compare


def assess(kind, value, language=None):
    if kind == "url":
        result = urlcheck.check(value)
        result["model"] = signal(kind, value)
    elif kind == "message":
        result = message.check(value)
        result["model"] = signal(kind, value, language)
    elif kind == "upi":
        result = upi.explain(value)
        result["model"] = signal("upi", value)
    elif kind == "qr":
        result = qr.analyse_image(value)
        for row in result.get("codes", []):
            target = row["result"].get("kind")
            if target in {"url", "upi_payment"}:
                row["result"]["model"] = signal("url" if target == "url" else "upi", row["payload"])
    else:
        raise ValueError("Unsupported input")
    from ..features.reference import reference

    if kind in ("url", "message"):
        extra = reference(kind, value, language)
        if extra:
            result["historical_reference"] = extra
    if kind == "qr":
        for row in result.get("codes", []):
            if row["result"].get("kind") == "url":
                extra = reference("url", row["payload"])
                if extra:
                    row["result"]["historical_reference"] = extra
    return result


def offer(text, report=None, quote="", permission="", language=None):
    from .recruitment import reference as recruitment_score
    patterns = {
        "upfront_payment": r"\b(deposit|registration fee|upfront fee)\b",
        "account_forwarding": r"\b(receive and forward|rent your account|share your bank account)\b",
    }
    leads = []
    for name, pattern in patterns.items():
        match = re.search(pattern, text, re.I)
        if match:
            leads.append(
                {"signal": name, "quote": match.group(), "span": list(match.span())}
            )
    return {
        "status": "review leads",
        "leads": leads,
        "listing_check": compare(text, quote, permission, report) if report else None,
        "model": signal("offer", text, language),
        "historical_reference": recruitment_score(text) if language in {None, "en"} else None,
        "mule_model": "untrained for confirmed mule activity",
        "confirmed_fraud": None,
    }


def recovery(incident, as_of=None, description="", details=None):
    from .rbi import assess_case
    framework = assess_case(details) if details and details.get("transaction_date") else None
    today = as_of or date.today()
    sources = [
        (
            "financial_fraud",
            "Report suspected financial cyberfraud through the national reporting channel.",
            "https://cybercrime.gov.in/",
        ),
        (
            "upi_dispute",
            "Use the grievance option in the participating bank’s UPI app for this transaction.",
            "https://www.npci.org.in/what-we-do/upi/faqs",
        ),
    ]
    if incident in ("financial_fraud","upi_dispute"):
        sources.append((incident,"Contact your bank immediately through its official fraud-reporting channel and retain the acknowledgement.", "https://www.rbi.org.in/scripts/BS_ViewMasDirections.aspx?id=13140"))
    checked = date(2026, 12, 30)
    from ..features.reference import reference

    register_path = os.getenv("FC_RECOVERY_REGISTER")
    if register_path:
        from .human_review import reviewed_steps

        return {
            "framework": framework,
        "topic_suggestion": reference("support", description) if description else None,
            "incident": incident,
            "as_of": today.isoformat(),
            **reviewed_steps(register_path, incident, today),
            "compensation": "Requires case-specific human verification",
        }
    return {
        "framework": framework,
        "topic_suggestion": reference("support", description) if description else None,
        "incident": incident,
        "as_of": today.isoformat(),
        "steps": [
            {
                "text": text,
                "source": source,
                "source_checked_on": checked.isoformat(),
                "human_verified_on": None,
                "review": "human source review pending",
                "stale": (today - checked).days > 90 or today < checked,
            }
            for kind, text, source in sources
            if kind == incident
        ],
        "compensation": "Requires case-specific human verification",
    }

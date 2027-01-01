"""Conditional RBI guidance from dated primary sources. The bank classifies the loss."""

from datetime import date, timedelta
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
import json
from pathlib import Path

SOURCES = Path(__file__).resolve().parents[3] / "knowledge/rbi_sources.json"
START = date(2027, 1, 1)


def rupees(value):
    try:
        d = Decimal(str(value))
        if (
            not d.is_finite()
            or d < 0
            or d > Decimal("1e12")
            or d.as_tuple().exponent < -2
        ):
            raise ValueError("Invalid money amount")
        return d
    except InvalidOperation as e:
        raise ValueError("Invalid money amount") from e


def delay(data, name):
    val = data.get(name)
    if val is None:
        return None
    if type(val) is not int or val < 0 or val > 36500:
        raise ValueError("Invalid reporting delay")
    return val


def assess_case(data):
    at = date.fromisoformat(data["transaction_date"])
    bank = data.get("bank_type", "unknown")
    branch = data.get("classification", "unknown")
    report_days = delay(data, "days_to_bank")
    cyber_days = delay(data, "days_to_portal_or_1930")
    sources = json.loads(SOURCES.read_text())
    result = {
        "transaction_date": at.isoformat(),
        "status": "case-specific verification required",
        "clauses": [],
        "estimate_inr": None,
        "observations": [],
        "unknown": [],
        "steps": [
            "Contact your bank using its registered reporting channel and keep its reference number.",
            "Report suspected financial cyberfraud to 1930 or the National Cyber Crime Reporting Portal.",
        ],
        "reporting_portal": "https://cybercrime.gov.in/",
        "regime": "before 2027" if at < START else "2027 amendment",
    }
    if bank not in (set(sources) - {"prior_commercial"}):
        result["unknown"].append(
            "Specify the regulated bank type. Wallets and other issuers can follow different directions."
        )
        return result
    if at < START and bank != "commercial":
        prior = json.loads(SOURCES.with_name("rbi_prior_scope.json").read_text())[bank]
        result.update(primary_source=prior["url"], source_checked="2027-01-01",
                      source_basis="Official master direction reference. No local byte archive for this edition.")
        if not prior["clauses"] or at < date.fromisoformat(prior["from"]):
            result["unknown"].append("The earlier entity-specific provisions for this date require review.")
            return result
        result["clauses"] = [prior["clauses"]]
    else:
        src = sources["prior_commercial" if at < START else bank]
        result.update(primary_source=src["url"], primary_sha256=src["sha256"],
                      source_checked=src["retrieved"])
        if at < date(2025, 11, 28):
            result["unknown"].append("This transaction predates the cited master direction.")
            return result
        if at < START:
            result["clauses"] = ["67–71"]
    if at < START:
        work = delay(data, "working_days_after_alert")
        if branch == "bank_fault":
            result["observations"].append(
                "Bank negligence or deficiency can lead to zero customer liability."
            )
        elif branch == "third_party_breach" and work is not None:
            result["observations"].append(
                "Zero-liability provision may apply."
                if work <= 3
                else "The lower of the transaction value and the applicable account cap may apply."
                if work <= 7
                else "The bank's approved policy determines liability."
            )
        else:
            result["unknown"].append(
                "Confirm the cause and the home branch's working days after the bank alert."
            )
        return result
    prefix = src["prefix"]
    result["clauses"] = ["3(2)", prefix + "K"]

    def clause(k):
        result["clauses"].append(prefix + k)

    if branch == "bank_fault":
        clause("L")
        result["observations"].append(
            "If the bank establishes its negligence or deficiency, the zero-liability and reversal provision applies."
        )
    elif branch == "third_party_breach":
        clause("M")
        if report_days is None:
            result["unknown"].append("Bank notification date is required.")
        else:
            result["observations"].append(
                "Zero liability may apply to a confirmed unauthorised third-party breach."
                if report_days <= 5
                else "The bank's policy determines liability for a later report."
            )
    elif branch == "customer_negligence":
        clause("N")
        clause("T(1)")
        clause("U")
        required = (
            "gross_loss",
            "recovered",
            "customer_type",
            "prior_lifetime_claim",
            "bank_confirmed_bona_fide",
            "days_to_bank",
            "days_to_portal_or_1930",
        )
        if any(data.get(k) is None for k in required):
            result["unknown"].append(
                "The compensation calculation requires both reporting delays, loss and recoveries, customer type, previous claim and the bank's bona-fide finding."
            )
        else:
            gross, recovered = rupees(data["gross_loss"]), rupees(data["recovered"])
            if recovered > gross:
                raise ValueError("Recoveries exceed gross loss")
            if any(
                type(data[k]) is not bool
                for k in ("prior_lifetime_claim", "bank_confirmed_bona_fide")
            ):
                raise ValueError("Invalid attestation")
            if at == date(2028, 1, 1):
                result["unknown"].append(
                    "Confirm the one-year end boundary with the bank."
                )
            elif (
                at < date(2028, 1, 1)
                and gross <= 50000
                and report_days <= 5
                and cyber_days <= 5
                and data["customer_type"] in ("individual", "sole_proprietor")
                and not data["prior_lifetime_claim"]
                and data["bank_confirmed_bona_fide"]
            ):
                amount = min(Decimal(25000), (gross - recovered) * Decimal("0.85"))
                result["estimate_inr"] = str(
                    amount.quantize(Decimal(".01"), rounding=ROUND_HALF_UP)
                )
                result["observations"].append(
                    "Conditional arithmetic under the stated facts. The bank decides the claim."
                )
            else:
                result["observations"].append(
                    "The supplied facts do not satisfy all small-value mechanism conditions."
                )
    else:
        result["unknown"].append(
            "Transaction initiation alone does not establish responsibility. The bank must classify the complaint."
        )
    if data.get("bank_received") and data.get("territory") in (
        "domestic",
        "cross_border",
    ):
        received = date.fromisoformat(data["bank_received"])
        if received < at:
            raise ValueError("Receipt precedes transaction")
        clause("Q")
        result["response_outer_date"] = (
            received + timedelta(days=45 if data["territory"] == "domestic" else 60)
        ).isoformat()
    return result

"""Turn a citizen check into auditable observations and a scoped triage decision."""

from ..evidence import EvidenceStore
from ..fusion import fuse


def build(kind, result):
    store = EvidenceStore()
    versions = {}
    units = [("input", result)]
    if kind == "qr":
        units = [
            (f"decoded payload {i + 1}", r["result"])
            for i, r in enumerate(result.get("codes", []))
        ]
        if not units:
            store.add(
                "rule",
                "failure",
                "QR payload could not be decoded",
                location="QR image",
            )
    inspected = bool(units)
    for location, r in units:
        if r.get("status") in {"MALFORMED", "NOT_CHECKED"}:
            inspected = False
            store.add("rule", "failure", "Unusable or unsupported input", location=location)
        for finding in r.get("findings", []):
            severity = finding.get("severity", "info")
            points = {"strong": 35, "warning": 10, "soft": 5}.get(severity, 0)
            store.add(
                "rule",
                "rule_hit",
                finding.get("text", str(finding.get("code", "warning"))),
                location=location,
                points=points,
                supports="citizen_observation",
            )
        for lead in r.get("leads", []):
            store.add(
                "rule",
                "lure",
                lead["signal"],
                location=f"listing characters {lead['span']}",
                points=8,
                supports="citizen_observation",
                note=lead["quote"],
            )
        for key, value in sorted(r.get("fields", {}).items()):
            store.add(
                "rule",
                "metadata",
                f"{key} = {value}",
                location=location,
                supports="citizen_observation",
            )
        field_status = r.get("model", {}).get("status")
        if field_status and field_status != "model estimate":
            store.add("ml", "coverage_gap", "Field classifier: " + field_status, location=location)
        if field_status == "model estimate":
            model = r["model"]
            versions.update({k: model[k] for k in ("data_sha256", "model_sha256")})
            store.add(
                "ml",
                "model_score",
                f"Fitted estimate {model['probability']:.3f}",
                location=location,
                points=max(0, 25 * (2 * model["probability"] - 1)),
                supports="citizen_observation",
            )
        historical = r.get("historical_reference")
        if historical:
            versions["historical_model_sha256"] = historical.get("model_sha256")
            review_points = 0.0
            if kind == "offer" and historical.get("score", 0.0) >= 0.5:
                review_points = 25 * (2 * historical["score"] - 1)
            store.add("ml", "model_score", historical.get("task", "Historical reference") + ": " +
                      (format(historical["score"], ".3f") if "score" in historical else historical["status"]),
                      location=location, points=review_points, supports="citizen_observation",note="Historical reference; field accuracy unmeasured.")
        if r.get("framework"):
            fw=r["framework"]
            for text in [*fw["observations"], *fw["unknown"]]:
                store.add("kb","metadata",text,location=fw.get("primary_source","RBI source review"),supports="citizen_observation")
        for step in r.get("steps", []):
            store.add(
                "kb",
                "metadata",
                step["text"],
                location=step["source"],
                supports="citizen_observation",
                note=step["review"],
            )
    store.add(
        "rule",
        "coverage_gap",
        {
            "offer": "Independent campaign outcome unavailable",
            "recovery": "Official guidance awaits human review",
            "url": "Site content and current ownership unverified",
            "message": "Sender identity unverified",
            "upi": "Recipient identity and transaction outcome unverified",
            "qr": "Destination identity unverified",
        }[kind],
        location=kind,
    )
    risk = fuse(store, versions, checks_completed=inspected and kind != "recovery").to_dict()
    risk["assessment_scope"] = {
        "url": "URL structure and listed domain identity",
        "offer": "Submitted offer text",
        "message": "Submitted message and embedded link text",
        "upi": "Encoded payment fields",
        "qr": "Decoded destinations and supported fields",
        "recovery": "Conditional recovery guidance",
    }[kind]
    if kind == "recovery":
        risk.update(verdict="Recovery guidance", band="Recovery guidance", outcome="escalated")

    risk["guidance"] = [{
        "message": "Verify the request using a number you already have for the organisation.",
        "url": "Open the organisation’s known official site yourself to confirm the request.",
        "upi": "Compare the payee and amount inside your UPI app before authorising payment.",
        "qr": "Read the decoded destination and verify the recipient before continuing.",
        "offer": "Confirm the employer independently before paying a fee or forwarding money.",
        "recovery": "Contact the bank through its official channel and keep the complaint reference.",
    }[kind]]
    return {
        "kind": kind,
        "result": result,
        "risk": risk,
        "evidence": store.to_list(),
    }

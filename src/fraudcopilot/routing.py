"""Stop early only when the available evidence meets the intake contract."""

from . import kb
from .re.identity import load_registry


def decide(intake, features, store, force=False):
    if not intake.ok:
        return {"decision": "refer", "reason": "intake incomplete", "deep": False}
    matched = next(
        (
            i
            for i in kb.indicators()
            if i["type"] == "sha256"
            and i["value"] == intake.sha256
            and not i.get("weak")
        ),
        None,
    )
    if matched:
        store.add(
            "static",
            "rule_hit",
            "Original APK SHA-256 matches published indicator " + matched["id"],
            location="original APK digest",
            supports="known_bad_hash_or_domain",
            note=matched.get("source", ""),
        )
        if not force:
            return {
                "decision": "flagged",
                "reason": "exact published file digest",
                "deep": False,
            }
    sig = features.get("signature", {})
    signers = set(sig.get("signers", []))
    official = any(
        r.get("package") == features.get("package")
        and r.get("sha256", "").lower() in signers
        for values in load_registry().values()
        for r in values
    )
    issues = any(
        e.points
        or e.type == "failure"
        or e.supports in ("embedded_payload", "payload_not_observed")
        for e in store.all()
    )
    if (
        not force
        and not issues
        and official
        and sig.get("status") == "verified"
        and features.get("parsed")
        and features.get("model_outcome") == "cleared"
    ):
        return {
            "decision": "cleared",
            "reason": "complete in-support screen and registered signing identity",
            "deep": False,
        }
    return {
        "decision": "escalated",
        "reason": "deep evidence required or requested",
        "deep": True,
    }

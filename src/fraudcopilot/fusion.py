"""v0 fusion: transparent additive points + hard rules + abstention.
Later: replace with logistic stacking (z = b0 + b1*logit(p_ML) + ...), conformal abstention.
Principles: never output 'safe'; failures and unrecovered payloads block a Low band."""
from __future__ import annotations
from dataclasses import dataclass, asdict
from .evidence import EvidenceStore

HIGH, MEDIUM = 70, 40
HARD_FLOOR = 90


@dataclass
class RiskObject:
    band: str                 # High | Medium | Low-indicators | Needs Verification
    score: float
    drivers: list[str]        # evidence ids, strongest first
    uncertainty: list[str]    # why we are not sure
    guidance: list[str]
    versions: dict

    def to_dict(self) -> dict:
        return asdict(self)


def fuse(store: EvidenceStore, versions: dict | None = None, checks_completed: bool = True) -> RiskObject:
    items = store.all()
    scored = [e for e in items if e.points > 0]
    score = min(100.0, sum(e.points * e.confidence for e in scored))
    if store.has_support("known_bad_hash_or_domain"):
        score = max(score, HARD_FLOOR)
    drivers = [e.id for e in sorted(scored, key=lambda e: e.points * e.confidence, reverse=True)]

    uncertainty = []
    if any(e.type == "failure" for e in items):
        uncertainty.append("One or more analysis steps failed; failure is evidence, not a clean result.")
    if store.has_support("payload_not_observed"):
        uncertainty.append("A hidden/encrypted payload was not recovered (payload not observed).")

    if store.has_support("ml_flag"):
        uncertainty.append("The ML model flagged this app (a weak, capped signal that decays on newer apps); verify before installing.")

    if score >= HIGH:
        band = "High"
    elif score >= MEDIUM:
        band = "Medium"
    elif uncertainty or not checks_completed:
        band = "Needs Verification"
    else:
        band = "Low-indicators"   # NOT 'safe': only 'few indicators found by these checks'

    guidance = {
        "High": ["Do not install or open this. Do not enter OTP/UPI PIN. Delete the file and report via your bank / cybercrime.gov.in / 1930 if already used."],
        "Medium": ["Do not install until verified from the organisation's official website or app store."],
        "Needs Verification": ["Evidence is insufficient. Verify with the official source before installing."],
        "Low-indicators": ["Few indicators found by these checks. This is NOT a guarantee of safety; install only from official sources."],
    }[band]
    return RiskObject(band, round(score, 1), drivers, uncertainty, guidance, versions or {})

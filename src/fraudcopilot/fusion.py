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
    outcome: str
    not_observed: list[str]

    def to_dict(self) -> dict:
        out = asdict(self)
        out["verdict"] = self.band
        out["coverage_status"] = "partial" if self.not_observed else "no recorded gaps"
        return out


_CONFIGURED = object()


def fuse(store: EvidenceStore, versions: dict | None = None, checks_completed: bool = True, *, model_override=_CONFIGURED) -> RiskObject:
    items = store.all()
    scored = [e for e in items if e.points > 0]
    ml = min(25.0, sum(e.points * e.confidence for e in scored if e.source=="ml"))
    base = sum(e.points * e.confidence for e in scored if e.source!="ml")
    import os, json, hashlib
    from pathlib import Path
    versions = dict(versions or {})
    configured = os.getenv("FC_FUSION_MODEL")
    if model_override is not _CONFIGURED:
        if model_override is not None:
            from .train.evidence_fusion import probability, vector
            base = 100 * probability(model_override, vector(store.to_list()))
    elif configured:
        try:
            from .train.evidence_fusion import probability, vector
            raw = Path(configured).read_bytes()
            model = json.loads(raw)
            base = 100 * probability(model, vector(store.to_list()))
            versions["fusion_model_sha256"] = hashlib.sha256(raw).hexdigest()
            versions["fusion_data_sha256"] = model["data_sha256"]
        except (OSError, ValueError, KeyError, TypeError):
            store.add("ml","failure","Configured fusion unavailable",location="evidence fusion")
            items = store.all()
    score = min(100.0, base+ml)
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
    elif any(e.points > 0 and e.type not in {"failure", "coverage_gap"} for e in scored):
        band = "Warning signs"
    else:
        band = "Low-indicators"   # NOT 'safe': only 'few indicators found by these checks'

    guidance = {
        "High": ["Do not install or open this. Do not enter OTP/UPI PIN. Delete the file and report via your bank / cybercrime.gov.in / 1930 if already used."],
        "Medium": ["Do not install until verified from the organisation's official website or app store."],
        "Warning signs": ["Check the cited observations and verify the request independently."],
        "Needs Verification": ["Evidence is insufficient. Verify with the official source before installing."],
        "Low-indicators": ["Few indicators found by these checks. This is NOT a guarantee of safety; install only from official sources."],
    }[band]
    gaps = [f"{e.location}: {e.value}" for e in items if e.type in {"failure", "coverage_gap"}]
    outcome = "escalated" if gaps or band not in {"High", "Low-indicators"} else ("flagged" if band == "High" else "cleared")
    return RiskObject(band, round(score, 1), drivers, uncertainty, guidance, versions, outcome, gaps)

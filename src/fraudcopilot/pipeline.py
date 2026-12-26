from __future__ import annotations
from . import __version__
from .evidence import EvidenceStore
from .fusion import fuse
from .stage0.prechecks import run_stage0
from .apk.intake import intake
from .apk.dropper import scan_apk_entries
from .apk.extract import extract
from .apk.repair import repaired_path
from .re.signature import verify


def analyse_text(text: str) -> dict:
    s = EvidenceStore()
    feats = run_stage0(text, s)
    r = fuse(s, {"fraudcopilot": __version__, "stage": "0"}, checks_completed=bool(feats) or bool(s.all()))
    return {"risk": r.to_dict(), "features": feats, "evidence": s.to_list()}


def run_apk_stages(s: EvidenceStore, path: str, quarantine: str = "quarantine", pre_text: str | None = None, scorer=None):
    """Intake -> dropper scan -> manifest features -> (optional) ML score, all writing into evidence store `s`."""
    if pre_text:
        run_stage0(pre_text, s)           # pre-download evidence feeds the same fusion
    it = intake(path, s, quarantine)
    feats: dict = {}
    if it.ok:
        scan_apk_entries(it.quarantine_path, s)
        feats = extract(repaired_path(it.quarantine_path), s)
        feats["signature"] = verify(it.quarantine_path, s)
        if scorer is None:
            s.add("ml", "failure", "Trained deployment model unavailable", location="ml")
        if scorer is not None:
            feats["ml_score"] = scorer.score(repaired_path(it.quarantine_path), s)
    return it, feats


def analyse_apk(path: str, quarantine: str = "quarantine", pre_text: str | None = None, scorer=None) -> dict:
    s = EvidenceStore()
    it, feats = run_apk_stages(s, path, quarantine, pre_text, scorer)
    r = fuse(s, {"fraudcopilot": __version__, "stage": "0+APK"}, checks_completed=bool(it.ok and feats.get("parsed")))
    return {"sha256": it.sha256, "risk": r.to_dict(), "features": feats, "evidence": s.to_list()}

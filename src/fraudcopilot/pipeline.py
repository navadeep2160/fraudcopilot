from __future__ import annotations
from . import __version__
from .evidence import EvidenceStore
from .fusion import fuse
from .stage0.prechecks import run_stage0
from .apk.intake import intake
from .apk.dropper import scan_apk_entries
from .apk.extract import extract


def analyse_text(text: str) -> dict:
    s = EvidenceStore()
    feats = run_stage0(text, s)
    r = fuse(s, {"fraudcopilot": __version__, "stage": "0"})
    return {"risk": r.to_dict(), "features": feats, "evidence": s.to_list()}


def analyse_apk(path: str, quarantine: str = "quarantine", pre_text: str | None = None) -> dict:
    s = EvidenceStore()
    if pre_text:
        run_stage0(pre_text, s)           # pre-download evidence feeds the same fusion
    it = intake(path, s, quarantine)
    feats: dict = {}
    if it.ok:
        scan_apk_entries(it.quarantine_path, s)
        feats = extract(it.quarantine_path, s)
    r = fuse(s, {"fraudcopilot": __version__, "stage": "0+APK"})
    return {"sha256": it.sha256, "risk": r.to_dict(), "features": feats, "evidence": s.to_list()}

"""Evidence record + store. Every stage writes evidence; reports may only cite these IDs."""
from __future__ import annotations
from dataclasses import dataclass, asdict
from typing import Optional

SOURCES = {"static", "dynamic", "imported_dynamic", "ti", "llm", "ml", "rule", "kb"}
TYPES = {
    "permission", "api", "url", "domain", "channel", "lure", "component",
    "dropper", "entropy", "rule_hit", "metadata", "observation", "scenario", "model_score", "kb_conflict", "failure", "coverage_gap",
}


@dataclass
class Evidence:
    id: str
    source: str            # one of SOURCES
    type: str              # one of TYPES
    value: str             # what was observed
    location: str = ""     # e.g. "manifest", "assets/x.bin", "message text"
    confidence: float = 1.0
    points: float = 0.0    # heuristic contribution to risk score (0-100 scale), to be tuned/learned
    attck: Optional[str] = None   # ATT&CK Mobile id kept as DATA (verify ids against attack.mitre.org)
    supports: str = ""     # claim it supports, e.g. "otp_interception", "payload_not_observed"
    note: str = ""
    stage: str = "root"


class EvidenceStore:
    def __init__(self) -> None:
        self._items: list[Evidence] = []

    def add(self, source: str, type: str, value: str, **kw) -> Evidence:
        if source not in SOURCES:
            raise ValueError(f"bad source {source!r}")
        if type not in TYPES:
            raise ValueError(f"bad type {type!r}")
        from math import isfinite
        for k, default, limit in (("confidence",1.,1.),("points",0.,100.)):
            v=float(kw.get(k,default))
            if not isfinite(v) or not 0 <= v <= limit:
                raise ValueError(f"Invalid {k}")
        if kw.get("points",0)>0 and not kw.get("supports"):
            kw["supports"] = "assessment_gap" if type=="failure" else "heuristic_indicator"
        kw.setdefault("location", source)
        ev = Evidence(id=f"E-{len(self._items) + 1:04d}", source=source, type=type, value=value, **kw)
        self._items.append(ev)
        return ev

    def all(self) -> list[Evidence]:
        return list(self._items)

    def get(self, ev_id: str) -> Evidence:
        return next(e for e in self._items if e.id == ev_id)

    def has_support(self, claim: str) -> bool:
        return any(e.supports == claim for e in self._items)

    def to_list(self) -> list[dict]:
        return [asdict(e) for e in self._items]

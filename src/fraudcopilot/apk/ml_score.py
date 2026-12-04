"""ML score as ONE piece of evidence. Design rules (from the drift experiments):
 - ML can add suspicion; it never subtracts. A low score is NOT evidence of safety.
 - Points are capped (ML_CAP), so rules/dropper/KB evidence can outvote it.
 - Low feature coverage => the score is unreliable => recorded as a failure (band can't be Low).
 - The model file states which years it was trained on; detection decays on newer apps."""
from __future__ import annotations
from pathlib import Path
import joblib
from ..evidence import EvidenceStore
from .drebin_features import Vocabulary, raw_tokens

MIN_MATCHED = 10      # TUNE: below this many features present the vector is nearly empty
ML_CAP = 25.0
ML_CONFIDENCE = 0.7   # drift makes the score less trustworthy than a rule hit


class MLScorer:
    def __init__(self, pkl: str, lamda_root: str = "data/raw/lamda/LAMDA", version: str = "var_thresh_0.01", model: str = "GB"):
        blob = joblib.load(pkl)
        self.model_name = model
        self.m, self.cal, self.thr = blob["models"][model]
        self.fcols = blob["fcols"]
        self.trained_on = blob.get("trained_on", "unknown years")
        self.vocab = Vocabulary(blob["vocab"]) if "vocab" in blob else Vocabulary(Path(lamda_root) / version / "feature_mapping.csv")

    def score(self, apk_path: str, store: EvidenceStore):
        try:
            x, _report, _ = self.vocab.vectorize(raw_tokens(apk_path), self.fcols)
        except Exception as e:
            store.add("rule", "failure", f"ML feature extraction failed: {type(e).__name__}", location="ml")
            return None
        n = int(x.sum())
        p = float(self.cal.predict(self.m.predict_proba(x)[:, 1])[0])
        desc = f"{self.model_name} calibrated malware score {p:.2f} (threshold {self.thr:.2f}); {n} model features present"
        if n < MIN_MATCHED:
            store.add("ml", "failure", desc + ": too few features, score unreliable", location="ml",
                      note="Cannot rely on ML for this app; verify by other means.")
            return p
        if p > self.thr:
            pts = ML_CAP * (0.5 + 0.5 * (p - self.thr) / max(1e-9, 1 - self.thr))
            store.add("ml", "model_score", desc, location="ml", points=pts, confidence=ML_CONFIDENCE, supports="ml_flag",
                      note=f"Model trained on {self.trained_on}; detection decays on newer apps. Treated as a weak, capped signal.")
        else:
            store.add("ml", "model_score", desc, location="ml", points=0,
                      note=f"Below threshold. NOT evidence of safety (model trained on {self.trained_on}).")
        return p

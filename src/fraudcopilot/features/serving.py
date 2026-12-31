"""Load a locally trusted, fingerprinted field artifact and score a submitted APK."""

import hashlib
import json
from pathlib import Path
import joblib
from ..features import extract_vector, validate_model
from ..train.comparison import classify


class FieldScorer:
    def __init__(self, directory):
        root = Path(directory)
        registry = json.loads((root / "REGISTRY.json").read_text())
        raw = root / "model.joblib"
        with raw.open("rb") as file:
            if (
                hashlib.file_digest(file, "sha256").hexdigest()
                != registry["model_sha256"]
            ):
                raise ValueError("Model digest mismatch")
        validate_model(registry)
        self.artifact = joblib.load(raw)
        validate_model(self.artifact)
        self.versions = {
            k: registry[k]
            for k in ("model_sha256", "training_manifest_sha256", "feature_spec_sha256")
        }
        self.outcome = None

    def score(self, path, store):
        return self.score_vector(extract_vector(path), store)

    def score_vector(self, vector, store):
        p, self.outcome = classify(self.artifact, vector.reshape(1, -1))[
            0
        ]
        if self.outcome == "escalated":
            store.add(
                "ml",
                "failure",
                "Model abstained on this feature vector",
                location="field model",
            )
        else:
            store.add(
                "ml",
                "model_score",
                f"Calibrated historical malware score {p:.4f}",
                location="field model",
                points=25 * p if self.outcome == "flagged" else 0,
                supports="ml_flag" if self.outcome == "flagged" else "",
            )
        return p

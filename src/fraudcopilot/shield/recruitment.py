"""Portable historical EMSCAD classifier for submitted recruitment advertisement text."""

from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
import numpy as np
from scipy.special import expit
from sklearn.feature_extraction.text import HashingVectorizer

VECTORIZER = HashingVectorizer(
    n_features=16384, alternate_sign=False, ngram_range=(1, 2)
)
REGISTRY = Path(__file__).resolve().parents[3] / "data/demo/offer_reference.json"


def margin(model, texts):
    return VECTORIZER.transform(texts) @ np.asarray(model["weights"]) + model["bias"]


@lru_cache(maxsize=2)
def checkpoint(raw):
    entry = json.loads(REGISTRY.read_text())
    if hashlib.sha256(raw).hexdigest() != entry["model_sha256"]:
        raise ValueError("Unrecognised recruitment model")
    return json.loads(raw), entry


def reference(text):
    directory = os.environ.get("FC_REFERENCE_MODELS")
    if not directory:
        return None
    path = Path(directory) / "offer.json"
    if not path.is_file():
        return None
    try:
        model, entry = checkpoint(path.read_bytes())
        score = expit(model["slope"] * margin(model, [text[:8192]]) + model["offset"])
        return dict(
            entry,
            scope="historical reference",
            status="historical estimate",
            score=float(score[0]),
        )
    except (OSError, ValueError, KeyError):
        return {"status": "recruitment checkpoint unavailable or incompatible"}

"""Portable historical reference models. All outputs have limited task scope."""

from collections import Counter
import hashlib
import json
import math
import os
from pathlib import Path
import re
import unicodedata
import numpy as np
from scipy.special import expit
from ..features import extract_vector, validate_model

DIMS = 4096


def counts(text):
    text = unicodedata.normalize("NFKC", text).casefold()
    text = re.sub(r"(?:https?://|www\.)\S+", " urltoken ", text)
    text = re.sub(r"[\w.+-]+@[\w.-]+", " emailtoken ", text)
    text = re.sub(r"\d+", " numbertoken ", text)
    return Counter(
        int.from_bytes(hashlib.blake2s(w.encode(), digest_size=4).digest(), "little")
        % DIMS
        for w in re.findall(r"[^\W\d_]+", text)
    )


def banking_terms(text):
    tokens = re.findall("[a-z]+", unicodedata.normalize("NFKC", text).casefold())
    return sorted(
        {
            int.from_bytes(
                hashlib.blake2s(t.encode(), digest_size=4).digest(), "little"
            )
            % 8192
            for t in [*tokens, *[" ".join(pair) for pair in zip(tokens, tokens[1:])]]
        }
    )


def reference(kind, value, language=None):
    directory = os.getenv("FC_REFERENCE_MODELS")
    if not directory:
        return None
    root = Path(directory)
    try:
        registry = json.loads((root / "registry.json").read_text())
        raw = (root / (kind + ".json")).read_bytes()
        actual = hashlib.sha256(raw).hexdigest()
        entry = registry[kind]
        if actual != entry["model_sha256"]:
            raise ValueError("Checkpoint digest mismatch")
        m = json.loads(raw)
        base = {
            "task": entry["task"],
            "model_sha256": actual,
            "data_sha256": entry["data_sha256"],
            "scope": "historical reference",
        }
        if kind == "apk":
            validate_model(m)
            z = extract_vector(value) @ m["weights"] + m["intercept"]
        elif kind == "url":
            from ..shield.learned import url_features
            from urllib.parse import urlsplit

            group = "deep" if urlsplit(value).path not in ("", "/") else "root"
            if group not in m["supported"]:
                return dict(base, status="unrepresented legitimate path stratum")
            v = (np.array(url_features(value)) - m["mean"]) / m["scale"]
            z = v @ m["weights"] + m["intercept"]
        elif kind == "message":
            if language != "en":
                return dict(base, status="requires English input")
            terms = counts(value)
            weighted = {i: n * m["idf"][i] for i, n in terms.items()}
            norm = math.sqrt(sum(v * v for v in weighted.values())) or 1
            z = (
                m["intercept"]
                + sum(v * m["weights"][i] for i, v in weighted.items()) / norm
            )
        elif kind == "support":
            ids = banking_terms(value)
            scores = np.array(m["bias"]) + np.array(m["weights"])[:, ids].sum(axis=1)
            return dict(
                base, status="support topic", topic=m["classes"][int(scores.argmax())]
            )
        else:
            raise ValueError("Unknown task")
        return dict(base, status="historical estimate", score=float(expit(z)))
    except (OSError, IndexError, ValueError, TypeError, KeyError):
        return {"status": "reference model unavailable or incompatible"}

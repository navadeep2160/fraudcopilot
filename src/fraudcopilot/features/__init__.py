"""Canonical binary feature vector for supported APK and reference inputs."""

import hashlib
import json
from pathlib import Path
import numpy as np
from ..apk.drebin_features import raw_tokens

SPEC = Path(__file__).with_name("spec_v1.json")


def spec_hash():
    return hashlib.sha256(SPEC.read_bytes()).hexdigest()


def definitions():
    return json.loads(SPEC.read_text())["features"]


def extract_vector(path):
    tokens = raw_tokens(str(path))
    result = []
    for feature in definitions():
        result.append(int(feature["token"] in tokens[feature["group"]]))
    return np.asarray(result, dtype=np.uint8)


def project(row):
    cols = definitions()
    values = [float(row[f["name"]]) for f in cols]
    if any(value not in (0, 1) for value in values):
        raise ValueError("Expected a binary feature row")
    return np.asarray(values, dtype=np.uint8)


def validate_model(blob):
    if blob.get("feature_spec_sha256") != spec_hash():
        raise ValueError(
            "Feature specification mismatch; rebuild from versioned inputs"
        )

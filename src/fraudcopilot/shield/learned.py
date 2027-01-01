"""Offline classifiers for dated URL and independently labelled message inventories."""

import argparse
import csv
from collections import defaultdict
from hashlib import sha256
import json
import os
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
import unicodedata
import numpy as np
from publicsuffix2 import get_sld
from scipy.special import expit
from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.linear_model import LogisticRegression
from ..eval.cohorts import instant
from ..eval.metrics import evaluate

VERSION = "citizen-lexical-and-char-v1"
LANGUAGES = {"en", "hi", "te", "hinglish"}
TEXT = HashingVectorizer(
    analyzer="char", ngram_range=(2, 4), n_features=4096, alternate_sign=False
)
SPLITS = ("fit", "calibration", "test")


def url_features(text):
    u = urlsplit(text)
    if u.scheme not in ("https", "http") or not u.hostname or len(text) > 8192:
        raise ValueError("Invalid web address")
    host = u.hostname.encode("idna").decode("ascii")
    return [
        len(text),
        len(host),
        host.count("."),
        host.count("-"),
        sum(c.isdigit() for c in host),
        len(u.path),
        len(u.query),
        u.path.count("/"),
        int(u.scheme == "https"),
        int(u.username is not None),
    ]


def payment(text):
    uri = urlsplit(text)
    if uri.scheme.lower() != "upi" or uri.netloc.lower() != "pay" or len(text) > 8192:
        raise ValueError("Expected a UPI payment URI")
    fields = parse_qs(uri.query, keep_blank_values=True, max_num_fields=64)
    if len(fields.get("pa", [])) != 1 or "@" not in fields["pa"][0]:
        raise ValueError("Expected one payee address")
    return fields


def upi_features(text):
    # No recipient identity, transaction ID, or account-specific history enters the vector.
    fields = payment(text)
    amount = float(fields.get("am", ["0"])[0] or 0)
    if not np.isfinite(amount) or not 0 <= amount <= 1e12:
        raise ValueError("Invalid amount")
    return [np.log1p(amount), len(fields), sum(len(v)-1 for v in fields.values()),
            len(fields.get("tn", [""])[0]), len(fields.get("pn", [""])[0]),
            int("am" in fields), int("mc" in fields), int("cu" in fields)]


def matrix(kind, texts):
    if kind == "url":
        return np.array([url_features(t) for t in texts], dtype=float)
    if kind == "upi":
        return np.array([upi_features(t) for t in texts], dtype=float)
    if kind not in {"message", "offer"}:
        raise ValueError("Unknown citizen task")
    return TEXT.transform(texts)


def train(path, kind, dest):
    with Path(path).open(newline="") as stream:
        rows = list(csv.DictReader(stream))
    partitions = {k: [] for k in SPLITS}
    groups = {}
    seen = {}
    for r in rows:
        t = unicodedata.normalize("NFKC", r["value"]).strip()
        split = r["split"]
        label = int(r["label"])
        if (
            not t
            or len(t) > 8192
            or label not in (0, 1)
            or not r["label_source"].strip()
        ):
            raise ValueError("Invalid label or text")
        if split not in SPLITS:
            raise ValueError("Unknown partition")
        exact = t if kind in {"url", "upi"} else " ".join(t.casefold().split())
        if kind == "url":
            url_features(t)
            host = urlsplit(t).hostname
            group = get_sld(host, strict=True) or host
            stratum = "deep" if urlsplit(t).path not in ("", "/") else "root"
        elif kind == "upi":
            payee = payment(t)["pa"][0].strip().casefold()
            group = r["campaign"].strip()
            if not group or groups.setdefault(("payee", payee), split) != split:
                raise ValueError("A campaign is required and payees cannot cross partitions")
            stratum = "payment"
        else:
            group = r["campaign"]
            stratum = r["language"]
            if stratum not in LANGUAGES or not group:
                raise ValueError("Language and campaign required")
        if groups.setdefault(group, split) != split:
            raise ValueError("Related examples cross splits")
        observed_at = instant(r["date"])
        if exact in seen:
            if seen[exact] != (label, split):
                raise ValueError("Duplicate crosses split or label")
            continue
        seen[exact] = (label, split)
        partitions[split].append((t, label, stratum, observed_at))
    for k in SPLITS:
        if {r[1] for r in partitions[k]} != {0, 1}:
            raise ValueError("Each partition needs both classes")
        if kind == "url" and {r[2] for r in partitions[k] if r[1] == 0} != {
            "root",
            "deep",
        }:
            raise ValueError(
                "Legitimate root and deep links required in each partition"
            )
    for a, b in zip(SPLITS, SPLITS[1:]):
        if max(r[3] for r in partitions[a]) >= min(r[3] for r in partitions[b]):
            raise ValueError("Dates overlap partitions")
    fit, cal, test = (partitions[k] for k in SPLITS)
    x = matrix(kind, [r[0] for r in fit])
    model = LogisticRegression(max_iter=2000, random_state=17).fit(
        x, [r[1] for r in fit]
    )
    raw = model.decision_function(matrix(kind, [r[0] for r in cal]))
    sig = LogisticRegression().fit(raw.reshape(-1, 1), [r[1] for r in cal])
    supported = sorted({r[2] for r in fit})
    result = {
        "version": VERSION,
        "kind": kind,
        "data_sha256": sha256(Path(path).read_bytes()).hexdigest(),
        "supported": supported,
        "weights": model.coef_[0].tolist(),
        "bias": float(model.intercept_[0]),
        "slope": float(sig.coef_[0, 0]),
        "offset": float(sig.intercept_[0]),
    }
    strata = defaultdict(list)
    for t, y, group, _ in test:
        p = predict(result, t)
        strata[group].append(
            dict(label=y, probability=p, outcome="flagged" if p >= 0.5 else "cleared")
        )
    result["test_by_stratum"] = {
        k: evaluate(strata[k]) if strata[k] else {"status": "NOT YET MEASURED"}
        for k in sorted({"url": {"root", "deep"}, "upi": {"payment"}}.get(kind, LANGUAGES))
    }
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return result


def predict(model, value):
    if model["version"] != VERSION:
        raise ValueError("Unknown feature schema")
    x = matrix(model["kind"], [value])
    margin = (x @ np.asarray(model["weights"]))[0] + model["bias"]
    return float(expit(model["slope"] * margin + model["offset"]))


def signal(kind, value, language=None):
    path = os.getenv("FC_" + kind.upper() + "_MODEL")
    if not path:
        return {"status": "model unavailable"}
    try:
        raw = Path(path).read_bytes()
        model = json.loads(raw)
        if model["kind"] != kind:
            raise ValueError("Wrong classifier")
        if kind in {"message", "offer"} and language not in model["supported"]:
            return {"status": "language unverified or outside fitted coverage"}
        return {
            "status": "model estimate",
            "probability": predict(model, value),
            "data_sha256": model["data_sha256"],
            "model_sha256": sha256(raw).hexdigest(),
        }
    except (KeyError, ValueError, TypeError, OSError):
        return {"status": "model unavailable"}


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("kind", choices=("url", "message", "offer", "upi"))
    p.add_argument("csv", type=Path)
    p.add_argument("output", type=Path)
    a = p.parse_args()
    train(a.csv, a.kind, a.output)

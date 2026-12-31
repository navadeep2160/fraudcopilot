"""Rebuild portable reference weights from the four preserved historical inputs."""

import argparse
from collections import defaultdict
from hashlib import sha256
import gzip
import json
from pathlib import Path
import numpy as np
from scipy.sparse import csr_matrix
from sklearn.feature_extraction.text import TfidfTransformer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GroupShuffleSplit
from sklearn.preprocessing import StandardScaler
from historical_baseline import train as train_apk


def model_fit(x, y):
    return LogisticRegression(max_iter=1000, random_state=17, solver="lbfgs").fit(x, y)


def verify_refit(actual, pinned, fitted_dir, frozen_dir):
    """Verify provenance and every fitted coefficient against hash-pinned weights."""
    if set(actual) != set(pinned):
        raise ValueError("Unexpected model set")
    receipt = {}
    for name, expected in pinned.items():
        entry = actual[name]
        if {**entry, "model_sha256":expected["model_sha256"]} != expected:
            raise ValueError(f"Training provenance changed for {name}")
        raw = (fitted_dir / (name+".json")).read_bytes()
        if sha256(raw).hexdigest()!=entry["model_sha256"]:
            raise ValueError(f"Refit bytes changed for {name}")
        limit = 0.0
        exact = entry["model_sha256"]==expected["model_sha256"]
        if not exact:
            frozen = (frozen_dir / (name+".json")).read_bytes()
            if sha256(frozen).hexdigest()!=expected["model_sha256"]:
                raise ValueError(f"Untrusted frozen reference for {name}")
            ref, new = json.loads(frozen), json.loads(raw)
            if ref.keys()!=new.keys():
                raise ValueError(f"Refit structure changed for {name}")
            for key in ref:
                if ref[key]==new[key]:continue
                if key not in {"weights","bias","intercept"}:
                    raise ValueError(f"Refit metadata changed for {name}: {key}")
                a,b=np.asarray(ref[key],dtype=float),np.asarray(new[key],dtype=float)
                if a.shape!=b.shape or not np.allclose(a,b,atol=1e-10,rtol=0):
                    raise ValueError(f"Refit coefficients changed for {name}: {key}")
                limit=max(limit,float(np.max(np.abs(a-b))))
        receipt[name]={"byte_identical":exact,"max_coefficient_difference":limit,
                       "refit_sha256":entry["model_sha256"],"frozen_sha256":expected["model_sha256"]}
    return receipt


def rebuild(data, urls, out):
    out.mkdir(parents=True, exist_ok=True)
    registry = {}

    def save(kind, input_path, task, model, number):
        path = out / (kind + ".json")
        path.write_text(json.dumps(model, sort_keys=True, separators=(",", ":")) + "\n")
        registry[kind] = dict(
            task=task,
            training_examples=number,
            data_sha256=sha256(input_path.read_bytes()).hexdigest(),
            model_sha256=sha256(path.read_bytes()).hexdigest(),
        )

    apk = data / "uci813.zip"
    model = train_apk(apk, out / "apk.json")
    save("apk", apk, "historical malware profiles", model, model["profile_count"])
    sms = data / "historical_sms.json"
    corpus = json.loads(sms.read_text())
    if corpus["feature_version"] != "nfkc-redacted-blake2s-unigrams-v1":
        raise ValueError("Unknown SMS representation")
    bins = defaultdict(set)
    for row in corpus["rows"]:
        bins[tuple((int(i), int(v)) for i, v in row["counts"])].add(row["label"])
    profiles = [
        (k, next(iter(v))) for k, v in sorted(bins.items()) if len(v) == 1 and k
    ]

    def sparse(profiles, dim):
        rr, cc, vv = [], [], []
        for row, (features, _) in enumerate(profiles):
            for col, val in features:
                rr.append(row)
                cc.append(col)
                vv.append(val)
        return csr_matrix((vv, (rr, cc)), shape=(len(profiles), dim))

    transformer = TfidfTransformer()
    x = transformer.fit_transform(sparse(profiles, 4096))
    clf = model_fit(x, [int(y == "spam") for _, y in profiles])
    save(
        "message",
        sms,
        "historical English spam",
        {
            "weights": clf.coef_[0].tolist(),
            "idf": transformer.idf_.tolist(),
            "intercept": float(clf.intercept_[0]),
        },
        len(profiles),
    )
    raw = json.loads(urls.read_text())
    if len({r["id"] for r in raw}) != len(raw):
        raise ValueError("Duplicate historic URL record")
    x = np.asarray([r["features"] for r in raw])
    y = np.asarray([r["label"] for r in raw])
    groups = [r["domain_id"] for r in raw]
    train, _ = next(
        GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=17).split(
            x, y, groups
        )
    )
    scale = StandardScaler().fit(x[train])
    clf = model_fit(scale.transform(x[train]), y[train])
    strata = defaultdict(set)
    for i in train:
        strata[raw[i]["stratum"]].add(y[i])
    save(
        "url",
        urls,
        "historical phishing URL resemblance",
        {
            "weights": clf.coef_[0].tolist(),
            "intercept": float(clf.intercept_[0]),
            "mean": scale.mean_.tolist(),
            "scale": scale.scale_.tolist(),
            "supported": [k for k, v in strata.items() if len(v) == 2],
        },
        len(train),
    )
    bank = data / "banking77_features_v5.json.gz"
    labels = defaultdict(set)
    reserved = set()
    for split, topic, terms in json.loads(gzip.decompress(bank.read_bytes())):
        key = tuple(sorted(set(terms)))
        if split == "train":
            labels[key].add(topic)
        else:
            reserved.add(key)
    profiles = [
        ([(i, 1) for i in terms], next(iter(y)))
        for terms, y in sorted(labels.items())
        if len(y) == 1 and terms and terms not in reserved
    ]
    clf = model_fit(sparse(profiles, 8192), [y for _, y in profiles])
    save(
        "support",
        bank,
        "English banking support topic",
        {
            "weights": clf.coef_.tolist(),
            "bias": clf.intercept_.tolist(),
            "classes": clf.classes_.tolist(),
        },
        len(profiles),
    )
    (out / "registry.json").write_text(
        json.dumps(registry, indent=2, sort_keys=True) + "\n"
    )
    return registry


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for k in ("data", "urls", "out"):
        p.add_argument(k, type=Path)
    a = p.parse_args()
    rebuild(a.data, a.urls, a.out)

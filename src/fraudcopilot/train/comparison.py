"""Fit on dated feature inventories. The test partition never selects a model."""

import argparse
import hashlib
import json
import math
from pathlib import Path
import joblib
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score
from sklearn.svm import LinearSVC
from ..eval.cohorts import instant, load, validate
from ..eval.metrics import evaluate
from ..features import definitions, project, spec_hash, validate_model

SEEDS = (13, 17, 23, 29, 31)


def candidates(seed, optional=()):
    models = {
        "metadata_lr": LogisticRegression(max_iter=1000),
        "lr": LogisticRegression(max_iter=1000),
        "linear_svm": LinearSVC(random_state=seed),
        "forest": RandomForestClassifier(n_estimators=80, random_state=seed, n_jobs=1),
        "boosting": HistGradientBoostingClassifier(random_state=seed),
    }
    if "lightgbm" in optional:
        from lightgbm import LGBMClassifier

        models["lightgbm"] = LGBMClassifier(random_state=seed, n_jobs=1, verbosity=-1)
    if "xgboost" in optional:
        from xgboost import XGBClassifier

        models["xgboost"] = XGBClassifier(random_state=seed, n_jobs=1)
    return models


def scores(model, x):
    if hasattr(model, "decision_function"):
        return model.decision_function(x)
    return model.predict_proba(x)[:, 1]


def divide(rows, fraction):
    rows = sorted(rows, key=lambda r: (instant(r["first_seen_date"]), r["sha256"]))
    index = int(len(rows) * fraction)
    left, right = rows[:index], rows[index:]
    if (
        not left
        or not right
        or max(instant(r["collection_date"]) for r in left)
        >= min(instant(r["first_seen_date"]) for r in right)
    ):
        raise ValueError("Internal evaluation blocks must have distinct dates")
    for field in ("package", "campaign"):
        if {r[field] for r in left if r[field]} & {r[field] for r in right if r[field]}:
            raise ValueError("Internal blocks share a related group")
    return left, right


def xy(rows):
    y = np.asarray([int(r["label"]) for r in rows])
    if set(y) != {0, 1}:
        raise ValueError("Both classes required in each modelling partition")
    return np.asarray([project(r) for r in rows]), y


def classify(artifact, x):
    validate_model(artifact)
    raw = scores(artifact["model"], x[:, artifact["columns"]])
    p = artifact["calibrator"].predict_proba(raw.reshape(-1, 1))[:, 1]
    q = artifact["quantile"]
    outside = np.any((x < artifact["minimum"]) | (x > artifact["maximum"]), axis=1)
    return [
        (
            float(v),
            "escalated"
            if missing
            else "cleared"
            if v <= q and 1 - v > q
            else "flagged"
            if 1 - v <= q and v > q
            else "escalated",
        )
        for v, missing in zip(p, outside)
    ]


def train(manifest, output, holdout="family", optional=()):
    rows = load(manifest)
    for row in rows:
        row["feature_sha256"] = hashlib.sha256(project(row).tobytes()).hexdigest()
    validate(rows, holdout)
    fit, cal, test = (
        [r for r in rows if r["split"] == s] for s in ("fit", "calibration", "test")
    )
    dev, select = divide(fit, 0.75)
    sig, conf = divide(cal, 0.5)
    xd, yd = xy(dev)
    xs, ys = xy(select)
    xp, yp = xy(sig)
    xc, yc = xy(conf)
    xf, yf = xy(fit)
    xt, yt = xy(test)
    columns = np.arange(xd.shape[1])
    metadata = np.asarray(
        [
            i
            for i, f in enumerate(definitions())
            if f["group"] == "RequestedPermissionList"
        ]
    )
    trials = {}
    for seed in SEEDS:
        for name, model in candidates(seed, optional).items():
            ix = metadata if name == "metadata_lr" else columns
            model.fit(xd[:, ix], yd)
            trials.setdefault(name, []).append(
                float(average_precision_score(ys, scores(model, xs[:, ix])))
            )
    means = {k: float(np.mean(v)) for k, v in trials.items()}
    best = max(means, key=means.get)
    cutoff = means[best] - np.std(trials[best], ddof=1) / math.sqrt(len(SEEDS))
    chosen = next(k for k in trials if means[k] >= cutoff)
    ix = metadata if chosen == "metadata_lr" else columns
    model = candidates(SEEDS[0], optional)[chosen].fit(xf[:, ix], yf)
    sigmoid = LogisticRegression().fit(scores(model, xp[:, ix]).reshape(-1, 1), yp)
    pc = sigmoid.predict_proba(scores(model, xc[:, ix]).reshape(-1, 1))[:, 1]
    nonconformity = np.where(yc == 1, 1 - pc, pc)
    rank = math.ceil((len(yc) + 1) * 0.9)
    quantile = 1.0 if rank > len(yc) else float(sorted(nonconformity)[rank - 1])
    registry = {
        "name": chosen,
        "seed": SEEDS[0],
        "feature_spec_sha256": spec_hash(),
        "training_manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest(),
        "training_through": max(r["collection_date"] for r in fit),
        "selection_ap": trials,
        "quantile": quantile,
    }
    artifact = dict(
        registry,
        model=model,
        calibrator=sigmoid,
        columns=ix,
        minimum=xf.min(axis=0),
        maximum=xf.max(axis=0),
    )
    rows_test = [
        dict(r, probability=p, outcome=d)
        for r, (p, d) in zip(test, classify(artifact, xt))
    ]
    registry["test_metrics"] = evaluate(rows_test)
    registry["active_learning_simulation"] = {}
    for row in rows_test:
        month = instant(row["first_seen_date"]).strftime("%Y-%m")
        registry["active_learning_simulation"].setdefault(month, []).append(
            [abs(row["probability"] - 0.5), row["sha256"]]
        )
    registry["active_learning_simulation"] = {
        m: [x[1] for x in sorted(items)[:5]]
        for m, items in registry["active_learning_simulation"].items()
    }
    output.mkdir(parents=True, exist_ok=True)
    joblib.dump(artifact, output / "model.joblib")
    registry["model_sha256"] = hashlib.sha256(
        (output / "model.joblib").read_bytes()
    ).hexdigest()
    (output / "REGISTRY.json").write_text(
        json.dumps(registry, indent=2, sort_keys=True) + "\n"
    )
    return registry


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("manifest", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument(
        "--holdout", choices=("time", "family", "campaign"), default="family"
    )
    parser.add_argument(
        "--optional", action="append", choices=("lightgbm", "xgboost"), default=[]
    )
    args = parser.parse_args()
    train(args.manifest, args.output, args.holdout, args.optional)

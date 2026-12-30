"""Nonnegative logistic evidence fusion on independently labelled case reports."""

import argparse
import hashlib
import json
from pathlib import Path
import numpy as np
from scipy.optimize import minimize
from scipy.special import expit
from ..eval.cohorts import load, validate
from ..eval.metrics import evaluate

TYPES = (
    "permission",
    "dropper",
    "rule_hit",
    "scenario",
    "metadata",
    "api",
    "component",
    "kb_conflict",
)


def vector(evidence):
    groups = {k: set() for k in TYPES}
    for item in evidence:
        if item["source"] != "ml" and item["type"] in groups:
            groups[item["type"]].add(
                (item.get("supports"), item.get("location"), item.get("stage", "root"))
            )
    return [min(12, len(groups[k])) for k in TYPES]


def probability(model, values):
    if tuple(model["features"]) != TYPES or len(model["weights"]) != len(TYPES):
        raise ValueError("Unexpected fusion vocabulary")
    weights = np.asarray(model["weights"])
    if (
        np.any(weights < 0)
        or not np.isfinite(weights).all()
        or not np.isfinite(model["intercept"])
    ):
        raise ValueError("Invalid monotonic coefficients")
    return float(expit(model["intercept"] + weights @ values))


def replay_policy(case, model):
    from ..evidence import EvidenceStore
    from ..fusion import fuse

    store = EvidenceStore()
    for item in case["evidence"]:
        store.add(**{k: v for k, v in item.items() if k != "id"})
    return fuse(store, checks_completed=case.get("checks_completed", False), model_override=model)


def fit(manifest, output):
    rows = validate(load(manifest), "family")
    cases = []
    for row in rows:
        report = json.loads((manifest.parent / row["path"]).read_text())
        if report["sha256"] != row["sha256"]:
            raise ValueError("Case identity mismatch")
        cases.append((row, report))
    fit_cases = [(r, c) for r, c in cases if r["split"] == "fit"]
    x = np.asarray([vector(c["evidence"]) for r, c in fit_cases])
    y = np.asarray([int(r["label"]) for r, c in fit_cases])
    if set(y) != {0, 1}:
        raise ValueError("Both classes required")

    def loss(w):
        z = w[0] + x @ w[1:]
        return np.sum(np.logaddexp(0, z) - y * z) + 0.5 * np.dot(w[1:], w[1:])

    res = minimize(
        loss,
        np.zeros(len(TYPES) + 1),
        method="L-BFGS-B",
        bounds=[(None, None)] + [(0, None)] * len(TYPES),
    )
    if not res.success:
        raise ValueError("Evidence fusion did not converge")
    model = {
        "features": list(TYPES),
        "intercept": float(res.x[0]),
        "weights": res.x[1:].tolist(),
        "data_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest(),
    }
    measurements = {"fitted": [], "additive": []}
    for row, case in cases:
        if row["split"] != "test":
            continue
        for name, override in (("fitted", model), ("additive", None)):
            policy = replay_policy(case, override)
            measurements[name].append(dict(row, probability=policy.score / 100, outcome=policy.outcome))
    model["heldout"] = {k: evaluate(v) for k, v in measurements.items()}
    output.write_text(json.dumps(model, sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("manifest", type=Path)
    p.add_argument("output", type=Path)
    args = p.parse_args()
    fit(args.manifest, args.output)

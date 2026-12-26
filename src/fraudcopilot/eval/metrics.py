"""Measure a frozen decision policy, preserving undefined rates as null."""

from collections import defaultdict
import math
import numpy as np
from scipy.stats import binomtest
from sklearn.metrics import average_precision_score, roc_curve


def ratio(n, d):
    return n / d if d else None


def wilson(hits, total):
    if not total:
        return [None, None]
    z = 1.959963984540054
    p = hits / total
    den = 1 + z * z / total
    middle = (p + z * z / (2 * total)) / den
    width = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total**2)) / den
    return [max(0, middle - width), min(1, middle + width)]


def evaluate(records):
    if not records:
        raise ValueError("Empty evaluation")
    y = np.asarray([int(r["label"]) for r in records])
    p = np.asarray([float(r["probability"]) for r in records])
    d = np.asarray([r["outcome"] for r in records])
    if (
        not np.isin(y, [0, 1]).all()
        or not np.isfinite(p).all()
        or np.any((p < 0) | (p > 1))
        or not np.isin(d, ["flagged", "cleared", "escalated"]).all()
    ):
        raise ValueError("Invalid prediction record")
    accepted = d != "escalated"
    pos, neg = y == 1, y == 0
    hit = int(np.sum(pos & (d == "flagged")))
    recall = ratio(hit, int(pos.sum()))
    specificity = ratio(int(np.sum(neg & (d == "cleared"))), int(neg.sum()))
    ece = 0.0
    for index in range(10):
        mask = np.minimum((p * 10).astype(int), 9) == index
        if mask.any():
            ece += mask.mean() * abs(p[mask].mean() - y[mask].mean())
    both = pos.any() and neg.any()
    fixed = None
    if both:
        fp, tp, _ = roc_curve(y, p)
        fixed = float(max(tp[fp <= 0.01]))
    return {
        "n": len(y),
        "positive": int(pos.sum()),
        "recall": recall,
        "recall_wilson": wilson(hit, int(pos.sum())),
        "balanced_policy_recall": (recall + specificity) / 2 if both else None,
        "pr_auc_average_precision": float(average_precision_score(y, p))
        if both
        else None,
        "roc_recall_at_1pct_fpr": fixed,
        "ece": float(ece),
        "coverage": float(accepted.mean()),
        "abstention_rate": float(1 - accepted.mean()),
        "accepted_error": ratio(
            int(np.sum(accepted & ((d == "flagged") != pos))), int(accepted.sum())
        ),
    }


def grouped_bootstrap(records, group, seed=17, repeats=400):
    blocks = defaultdict(list)
    for row in records:
        blocks[row[group]].append(row)
    keys = sorted(blocks)
    rng = np.random.default_rng(seed)
    reps = []
    for _ in range(repeats):
        sample = [row for key in rng.choice(keys, len(keys)) for row in blocks[key]]
        metric = evaluate(sample)["balanced_policy_recall"]
        if metric is not None:
            reps.append(metric)
    return np.quantile(reps, [0.025, 0.975]).tolist() if reps else [None, None]


def mcnemar(correct_a, correct_b):
    if len(correct_a) != len(correct_b):
        raise ValueError("Unpaired predictions")
    changes = [
        (bool(a), bool(b)) for a, b in zip(correct_a, correct_b) if bool(a) != bool(b)
    ]
    return (
        float(binomtest(sum(a for a, _ in changes), len(changes), 0.5).pvalue)
        if changes
        else 1.0
    )

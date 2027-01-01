"""Evaluate unchanged historical checkpoints on reserved rows or distinct unseen profiles."""

import argparse
from collections import defaultdict
import csv
import gzip
from hashlib import sha256
import io
import json
from pathlib import Path
from zipfile import ZipFile
import numpy as np
from scipy.special import expit
from sklearn.metrics import (
    average_precision_score,
    balanced_accuracy_score,
    confusion_matrix,
    f1_score,
)
from sklearn.model_selection import GroupShuffleSplit
from fraudcopilot.features import definitions
from fraudcopilot.features.reference import counts


SMS_DIGEST = "7d039a24a6083ed9ef0f806ebad56bbb976e3aeb8de05669173bfdc4996c239d"
ROOT = Path(__file__).resolve().parents[1]


def file_digest(path):
    return sha256(path.read_bytes()).hexdigest()


def binary(truth, scores):
    predicted = np.asarray(scores) >= 0.5
    return {
        "scored": len(truth),
        "positive": sum(map(int, truth)),
        "cutoff": 0.5,
        "confusion_actual_rows_0_1": confusion_matrix(
            truth, predicted, labels=[0, 1]
        ).tolist(),
        "average_precision": float(average_precision_score(truth, scores)),
        "balanced_accuracy": float(balanced_accuracy_score(truth, predicted)),
    }


def evaluate(models, inputs, sms):
    registry = json.loads((ROOT / "data/demo/reference_registry.json").read_text())
    names = {
        "apk": "uci813.zip",
        "url": "url_features.json",
        "message": "historical_sms.json",
        "support": "banking77_features_v5.json.gz",
    }
    weights = {}
    for kind, filename in names.items():
        model = models / (kind + ".json")
        if (
            file_digest(model) != registry[kind]["model_sha256"]
            or file_digest(inputs / filename) != registry[kind]["data_sha256"]
        ):
            raise ValueError("Unexpected checkpoint or training input for " + kind)
        weights[kind] = json.loads(model.read_text())
    part = ROOT / "data/demo/historical_partition.csv"
    if file_digest(part) != weights["apk"]["partition_sha256"]:
        raise ValueError("APK fit partition differs")
    with part.open() as stream:
        fit_ids = {
            int(row["csv_data_row"])
            for row in csv.DictReader(stream)
            if row["partition"] == "fit"
        }
    seen = set()
    reserved = defaultdict(set)
    cols = [f["name"] for f in definitions()]
    with (
        ZipFile(inputs / names["apk"]) as archive,
        archive.open("TUANDROMD.csv") as stream,
    ):
        for i, row in enumerate(csv.DictReader(io.TextIOWrapper(stream)), 1):
            if row["Label"].strip() not in {"0", "1"}:
                continue
            profile = tuple(int(float(row[c])) for c in cols)
            if i in fit_ids:
                seen.add(profile)
            else:
                reserved[profile].add(int(row["Label"]))
    profiles = [
        (k, next(iter(v))) for k, v in reserved.items() if k not in seen and len(v) == 1
    ]
    w = weights["apk"]
    apk = binary(
        [y for _, y in profiles],
        expit(np.array([x for x, _ in profiles]) @ w["weights"] + w["intercept"]),
    )
    apk.update(
        unit="unique unambiguous non-fit 90-feature profile",
        population="TUANDROMD historical labels",
        overlaps_excluded=len(seen.intersection(reserved)),
        ambiguous_unseen_excluded=sum(
            len(v) > 1 for k, v in reserved.items() if k not in seen
        ),
    )
    urls = json.loads((inputs / names["url"]).read_text())
    _, test = next(
        GroupShuffleSplit(n_splits=1, test_size=0.25, random_state=17).split(
            urls, groups=[r["domain_id"] for r in urls]
        )
    )
    w = weights["url"]
    eligible = [urls[i] for i in test if urls[i]["stratum"] in w["supported"]]
    x = (np.array([r["features"] for r in eligible]) - w["mean"]) / w["scale"]
    url = binary(
        [r["label"] for r in eligible], expit(x @ w["weights"] + w["intercept"])
    )
    url.update(
        unit="held-out URL, grouped by registrable domain",
        total_reserved=len(test),
        abstained=len(test) - len(eligible),
    )
    corpus = json.loads(gzip.decompress((inputs / names["support"]).read_bytes()))
    w = weights["support"]
    fit_terms = set()
    test_terms = defaultdict(set)
    for split, topic, terms in corpus:
        key = tuple(sorted(set(terms)))
        if split == "train":
            fit_terms.add(key)
        elif split == "test" and key:
            test_terms[key].add(topic)
    y, pred = [], []
    coef = np.array(w["weights"])
    for terms, topics in test_terms.items():
        if terms in fit_terms or len(topics) != 1:
            continue
        y.append(next(iter(topics)))
        pred.append(
            w["classes"][
                int(np.argmax(np.array(w["bias"]) + coef[:, list(terms)].sum(axis=1)))
            ]
        )
    support = {
        "population": "Banking77 test, distinct unambiguous non-overlapping profiles",
        "scored": len(y),
        "classes": w["classes"],
        "macro_f1": float(f1_score(y, pred, average="macro")),
        "confusion_actual_rows": confusion_matrix(
            y, pred, labels=w["classes"]
        ).tolist(),
    }
    result = {
        "scope": "Frozen historical reference weights. Cross-sectional proxy targets. Field fraud performance unmeasured.",
        "model_hashes": {k: v["model_sha256"] for k, v in registry.items()},
        "apk": apk,
        "url": url,
        "support": support,
    }
    if sms is not None:
        if file_digest(sms) != SMS_DIGEST:
            raise ValueError("Unexpected full SMS corpus")
        trained = json.loads((inputs / names["message"]).read_text())["rows"]
        fitted = {tuple(sorted((i, n) for i, n in row["counts"])) for row in trained}
        terms_fit = [set(dict(x)) for x in fitted]
        sms_rows = defaultdict(set)
        for line in sms.read_text().splitlines():
            label, body = line.split("\t", 1)
            if label not in {"ham", "spam"}:
                raise ValueError("Unknown SMS label")
            sms_rows[tuple(sorted(counts(body).items()))].add(int(label == "spam"))
        w = weights["message"]
        truth, scores = [], []
        for key, labels in sms_rows.items():
            if not key or key in fitted or len(labels) != 1:
                continue
            terms = set(dict(key))
            if any(
                len(terms & other) >= 0.75 * len(terms | other) for other in terms_fit
            ):
                continue
            vector = np.array([n * w["idf"][i] for i, n in key])
            score = vector @ [w["weights"][i] for i, n in key] / np.linalg.norm(vector)
            truth.append(next(iter(labels)))
            scores.append(float(expit(w["intercept"] + score)))
        result["message"] = dict(
            binary(truth, scores),
            population="English SMS spam, exact duplicates collapsed; Jaccard >=0.75 against training excluded",
            source_sha256=SMS_DIGEST,
        )
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("models", type=Path)
    parser.add_argument("inputs", type=Path)
    parser.add_argument("--sms", type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    result = evaluate(args.models, args.inputs, args.sms)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2) + "\n")

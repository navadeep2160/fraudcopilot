"""Fit a recruitment-ad classifier from the published, labelled EMSCAD archive."""

import argparse
from collections import defaultdict
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import re
from zipfile import ZipFile
import numpy as np
from scipy.special import expit
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    average_precision_score,
    balanced_accuracy_score,
    brier_score_loss,
    confusion_matrix,
)
from fraudcopilot.shield.recruitment import VECTORIZER

ARCHIVE = "f16bb321da9fb38afb9a028a63a7d9d480889beda9342735927f00f4b2bd15ec"


def normal(text):
    return " ".join(re.sub(r"<[^>]+>", " ", text).casefold().split())


def digest(text):
    return sha256(text.encode()).hexdigest()


def fit(source, out):
    if sha256(source.read_bytes()).hexdigest() != ARCHIVE:
        raise ValueError("Unexpected EMSCAD archive")
    rows = []
    owners = defaultdict(set)
    labels = defaultdict(set)
    with ZipFile(source) as z, z.open("fake_job_postings.csv") as f:
        for row in csv.DictReader(io.TextIOWrapper(f, encoding="utf-8-sig")):
            text = (row["title"].strip() + " " + row["description"].strip())[:8192]
            description = normal(row["description"])
            if not description or not text.strip():
                continue
            key = digest(description)
            group = digest(normal(row["company_profile"]) or description)
            bucket = int(group[:8], 16) % 10
            split = "test" if bucket < 2 else "calibration" if bucket == 2 else "fit"
            y = int(row["fraudulent"])
            labels[key].add(y)
            owners[key].add(split)
            rows.append((key, group, split, text, y))
    parts = defaultdict(list)
    seen = set()
    for key, group, split, text, y in rows:
        if key in seen or len(owners[key]) != 1 or len(labels[key]) != 1:
            continue
        seen.add(key)
        parts[split].append((text, y))

    def xy(split):
        texts, y = zip(*parts[split])
        return VECTORIZER.transform(texts), np.array(y)

    x, y = xy("fit")
    clf = LogisticRegression(
        max_iter=1000, random_state=17, class_weight="balanced"
    ).fit(x, y)
    xc, yc = xy("calibration")
    cal = LogisticRegression(random_state=17).fit(
        clf.decision_function(xc).reshape(-1, 1), yc
    )
    model = dict(
        weights=clf.coef_[0].round(10).tolist(),
        bias=round(float(clf.intercept_[0]), 10),
        slope=round(float(cal.coef_[0, 0]), 10),
        offset=round(float(cal.intercept_[0]), 10),
    )
    out.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(model, separators=(",", ":"), sort_keys=True) + "\n").encode()
    (out / "offer.json").write_bytes(raw)
    entry = dict(
        task="historical fraudulent recruitment advertisement",
        training_examples=len(y),
        data_sha256=ARCHIVE,
        model_sha256=sha256(raw).hexdigest(),
    )
    xt, yt = xy("test")
    prob = expit(
        model["slope"] * (xt @ model["weights"] + model["bias"]) + model["offset"]
    )
    receipt = dict(
        source="https://doi.org/10.3390/fi9010006",
        archive_sha256=ARCHIVE,
        grouping="Hash of normalized company profile, otherwise exact description. Related campaigns without matching identifiers may remain.",
        counts={
            k: dict(total=len(v), positive=sum(y for _, y in v))
            for k, v in parts.items()
        },
        excluded=len(rows) - len(seen),
        model=entry,
        test=dict(
            cutoff=0.5,
            average_precision=float(average_precision_score(yt, prob)),
            brier=float(brier_score_loss(yt, prob)),
            balanced_accuracy=float(balanced_accuracy_score(yt, prob >= 0.5)),
            confusion_actual_rows_0_1=confusion_matrix(yt, prob >= 0.5).tolist(),
        ),
        scope="Historical English job advertisements. Indian mule recruitment remains unmeasured.",
    )
    (out / "offer-registry.json").write_text(json.dumps(entry, indent=2) + "\n")
    (out / "offer-evaluation.json").write_text(json.dumps(receipt, indent=2) + "\n")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("archive", type=Path)
    p.add_argument("output", type=Path)
    a = p.parse_args()
    fit(a.archive, a.output)

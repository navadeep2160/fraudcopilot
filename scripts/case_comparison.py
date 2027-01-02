"""Summarise paired, independently labelled runs and disclosure of missing variants."""

from collections import defaultdict
import csv
import json
from pathlib import Path
import numpy as np
from fraudcopilot.eval.cohorts import load, validate, instant
from fraudcopilot.eval.metrics import evaluate, mcnemar

VARIANTS = (
    "metadata_only",
    "tier1",
    "tier2",
    "no_scenarios",
    "with_scenarios",
    "no_llm",
    "with_llm",
)


def compare(manifest, out):
    rows = validate(load(manifest), "family")
    test = [r for r in rows if r["split"] == "test"]
    base = manifest.resolve().parent
    out.mkdir(parents=True, exist_ok=True)
    pred = defaultdict(list)
    latency = defaultdict(list)
    correct = {}
    for variant in VARIANTS:
        complete = all(r.get(variant) for r in test)
        if not complete:
            continue
        correct[variant] = []
        for row in test:
            path = (base / row[variant]).resolve()
            if not path.is_relative_to(base):
                raise ValueError("Case file outside manifest directory")
            case = json.loads(path.read_text())
            if (
                case["sha256"] != row["sha256"]
                or case.get("evaluation_variant") != variant
            ):
                raise ValueError("Variant or case identity mismatch")
            risk = case["risk"]
            record = dict(row, probability=risk["score"] / 100, outcome=risk["outcome"])
            p = pred[variant, "overall", "all"]
            p.append(record)
            pred[
                variant, "month", instant(row["first_seen_date"]).strftime("%Y-%m")
            ].append(record)
            pred[variant, "family", row["family"] or "unknown"].append(record)
            correct[variant].append(
                (record["outcome"] == "flagged" and row["label"] == "1")
                or (record["outcome"] == "cleared" and row["label"] == "0")
            )
            for tier, seconds in case.get("tier_seconds", {}).items():
                seconds = float(seconds)
                if not np.isfinite(seconds) or seconds < 0:
                    raise ValueError("Invalid timing")
                latency[variant, tier].append(seconds)

    def write(name, header, records):
        with (out / name).open("w", newline="") as stream:
            w = csv.writer(stream)
            w.writerow(header)
            w.writerows(records)

    summary = []
    for (variant, view, group), records in sorted(pred.items()):
        m = evaluate(records)
        benign = [r for r in records if r["label"] == "0"]
        fa = sum(r["outcome"] == "flagged" for r in benign)
        summary.append(
            [
                variant,
                view,
                group,
                m["n"],
                m["recall"],
                fa,
                len(benign),
                m["coverage"],
                m["accepted_error"],
                sum(r["outcome"] == "escalated" for r in records),
            ]
        )
    summary.extend(
        [v, "overall", "NOT YET MEASURED", "", "", "", "", "", "", ""]
        for v in VARIANTS
        if v not in correct
    )
    write(
        "ablations.csv",
        [
            "variant",
            "view",
            "group",
            "cases",
            "recall",
            "false_flags",
            "benign",
            "coverage",
            "accepted_error",
            "referrals",
        ],
        summary,
    )
    write(
        "tier_latency.csv",
        ["variant", "tier", "cases", "median_seconds", "p95_seconds"],
        [
            [v, t, len(values), np.median(values), np.quantile(values, 0.95)]
            for (v, t), values in sorted(latency.items())
        ],
    )
    write(
        "paired_comparisons.csv",
        ["first", "second", "mcnemar_two_sided"],
        [
            [v, w, mcnemar(correct[v], correct[w])]
            for v, w in (
                ("tier1", "tier2"),
                ("no_scenarios", "with_scenarios"),
                ("no_llm", "with_llm"),
            )
            if v in correct and w in correct
        ],
    )

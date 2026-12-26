"""Evaluate an already partitioned inventory with frozen predictions."""

import argparse
import csv
import json
from collections import defaultdict
from pathlib import Path
from fraudcopilot.eval.cohorts import load, validate, instant
from fraudcopilot.eval.metrics import evaluate, grouped_bootstrap


def report(path, out, holdout):
    rows = validate(load(path), holdout)
    test = sorted((r for r in rows if r["split"] == "test"), key=lambda r: r["sha256"])
    groups = defaultdict(list)
    for row in test:
        groups["all", "all"].append(row)
        groups["family", row["family"] or "unknown"].append(row)
        groups["month", instant(row["first_seen_date"]).strftime("%Y-%m")].append(row)
    metrics = [
        dict(view=k[0], group=k[1], **evaluate(v)) for k, v in sorted(groups.items())
    ]
    monthly = [m["balanced_policy_recall"] for m in metrics if m["view"] == "month"]
    aut = None
    if len(monthly) > 1 and all(x is not None for x in monthly):
        months = [m["group"] for m in metrics if m["view"] == "month"]
        offsets = [int(s[:4]) * 12 + int(s[-2:]) for s in months]
        if all(b - a == 1 for a, b in zip(offsets, offsets[1:])):
            aut = sum((a + b) / 2 for a, b in zip(monthly, monthly[1:])) / (
                len(monthly) - 1
            )
    out.mkdir(parents=True, exist_ok=True)
    with (out / "metrics.csv").open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(metrics[0]))
        writer.writeheader()
        writer.writerows(metrics)
    extra = {
        "AUT_monthly": aut,
        "package_bootstrap_95": grouped_bootstrap(test, "package"),
    }
    (out / "results.md").write_text(
        "# Held-out evaluation\n\n```json\n" + json.dumps(extra, indent=2) + "\n```\n"
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("manifest", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("--holdout", choices=("time", "family", "campaign"), default="time")
    a = p.parse_args()
    report(a.manifest, a.output, a.holdout)

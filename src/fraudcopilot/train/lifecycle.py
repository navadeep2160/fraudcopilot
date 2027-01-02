"""Compare trusted local APK models on the newest complete, labelled holdout month."""

import argparse
from collections import defaultdict
from contextlib import contextmanager
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import tempfile

import numpy as np

from ..eval.cohorts import instant, load, validate
from ..features.serving import FieldScorer
from .comparison import classify, train, xy


def compare(labels, groups, incumbent, challenger):
    if not (len(labels) == len(groups) == len(incumbent) == len(challenger)):
        raise ValueError("Paired records required")
    if set(labels) != {0, 1} or len(set(groups)) < 2:
        raise ValueError("Insufficient holdout groups or classes")
    grouped = defaultdict(list)
    for label, group, a, b in zip(labels, groups, incumbent, challenger):
        if not group or not all(0 <= p[0] <= 1 for p in (a, b)):
            raise ValueError("Invalid group or estimated probability")
        grouped[group].append((a[0] - label) ** 2 - (b[0] - label) ** 2)
    means = np.array([np.mean(grouped[g]) for g in sorted(grouped)])
    rng = np.random.default_rng(137)
    samples = [float(np.mean(rng.choice(means, size=len(means)))) for _ in range(2000)]
    lower, upper = map(float, np.quantile(samples, [0.025, 0.975]))

    def failures(rows):
        return (
            sum(y == 0 and p[1] == "flagged" for y, p in zip(labels, rows)),
            sum(y == 1 and p[1] == "cleared" for y, p in zip(labels, rows)),
            sum(p[1] == "escalated" for p in rows),
        )

    old, new = failures(incumbent), failures(challenger)
    return {
        "promote": lower > 0 and all(n <= o for n, o in zip(new, old)),
        "mean_group_brier_improvement": float(means.mean()),
        "bootstrap_95": [lower, upper],
        "groups": len(means),
        "records": len(labels),
        "incumbent_errors_and_referrals": old,
        "challenger_errors_and_referrals": new,
    }


@contextmanager
def locked(root):
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (root / ".registry.lock").open("a") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield


def switch(root, directory):
    target = Path(directory).resolve(strict=True)
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        link = Path(tmp) / "current"
        link.symlink_to(target, target_is_directory=True)
        os.replace(link, root / "current")


def rollback(root):
    with locked(root):
        active = (root / "current").resolve(strict=True)
        receipt = json.loads((active / "decision.json").read_text())
        previous = Path(receipt["previous"])
        model = FieldScorer(previous)
        if model.versions["model_sha256"] != receipt["previous_sha256"]:
            raise ValueError("Previous checkpoint changed")
        switch(root, previous)


def run(root, manifest, signed, month):
    import re
    from datetime import datetime, timezone

    if not re.fullmatch(r"[0-9]{4}-(0[1-9]|1[0-2])", month) or month >= datetime.now(
        timezone.utc
    ).strftime("%Y-%m"):
        raise ValueError("A completed UTC calendar month is required")
    inputs = load(manifest)
    validate(inputs, "family")
    meta = json.loads(signed.read_text())
    if (
        meta.get("population") != "independently_adjudicated_field"
        or not meta.get("reviewer")
        or not meta.get("label_protocol")
        or meta.get("manifest_sha256") != sha256(manifest.read_bytes()).hexdigest()
    ):
        raise ValueError("A reviewer-attested field manifest is required")
    test = [r for r in inputs if r["split"] == "test"]
    if {instant(r["first_seen_date"]).strftime("%Y-%m") for r in test} != {month}:
        raise ValueError("Reserve the newest month as one promotion holdout")
    earliest = min(instant(r["first_seen_date"]) for r in test)
    with locked(root):
        spent = root / ("evaluated-" + month + ".json")
        if spent.exists():
            raise ValueError("Holdout month already used for a decision")
        old = (root / "current").resolve(strict=True)
        old_info = json.loads((old / "REGISTRY.json").read_text())
        boundary = old_info.get("observed_through")
        if not boundary or instant(boundary) >= earliest:
            raise ValueError(
                "Incumbent calibration/evaluation cutoff must precede the holdout"
            )
        a = FieldScorer(old)
        with tempfile.TemporaryDirectory(dir=root) as stage:
            directory = Path(stage) / "candidate"
            info = train(manifest, directory)
            b = FieldScorer(directory)
            x, y = xy(test)
            outcome = compare(
                y.tolist(),
                [r.get("campaign") or r["package"] for r in test],
                classify(a.artifact, x),
                classify(b.artifact, x),
            )
            outcome.update(
                previous=str(old),
                previous_sha256=a.versions["model_sha256"],
                month=month,
                candidate_sha256=b.versions["model_sha256"],
                manifest_sha256=meta["manifest_sha256"],
            )
            info["observed_through"] = max(
                instant(r["collection_date"]) for r in inputs
            ).isoformat()
            (directory / "REGISTRY.json").write_text(json.dumps(info, indent=2) + "\n")
            decision = json.dumps(outcome, indent=2) + "\n"
            (directory / "decision.json").write_text(decision)
            target = root / (month + "-" + b.versions["model_sha256"])
            if target.exists():
                raise ValueError("Candidate directory already exists")
            directory.rename(target)
            # Persist the comparison before making the atomic change in serving.
            temp = Path(stage) / "evaluated.json"
            temp.write_text(decision)
            os.replace(temp, spent)
            if outcome["promote"]:
                switch(root, target)
            return outcome


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    sub = parser.add_subparsers(dest="action", required=True)
    init = sub.add_parser("init")
    init.add_argument("trusted_model", type=Path)
    sub.add_parser("rollback")
    cycle = sub.add_parser("compare")
    cycle.add_argument("manifest", type=Path)
    cycle.add_argument("attestation", type=Path)
    cycle.add_argument("month")
    args = parser.parse_args()
    if args.action == "init":
        with locked(args.root):
            if (args.root / "current").is_symlink():
                raise ValueError("Champion already exists")
            FieldScorer(args.trusted_model)
            info = json.loads((args.trusted_model / "REGISTRY.json").read_text())
            instant(info["observed_through"])
            switch(args.root, args.trusted_model)
    elif args.action == "rollback":
        rollback(args.root)
    else:
        print(
            json.dumps(
                run(args.root, args.manifest, args.attestation, args.month), indent=2
            )
        )


if __name__ == "__main__":
    main()

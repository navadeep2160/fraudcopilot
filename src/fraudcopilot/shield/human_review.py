"""Offline validation and agreement for human message and official-source reviews."""

import argparse
import csv
import json
from collections import Counter, defaultdict
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit

from ..eval.cohorts import instant
from .learned import LANGUAGES

MESSAGE_FIELDS = (
    "message_id", "origin", "value", "language", "campaign", "observed_at", "source_ref",
    "reviewer_a", "date_a", "label_a", "reviewer_b", "date_b", "label_b",
    "disagreement", "adjudicator", "adjudicated_on", "final_label", "split",
)
RECOVERY_FIELDS = (
    "step_id", "incident", "kind", "status", "official_source_url", "section",
    "source_date", "checked_on", "reviewer", "step_text", "review_note",
)
TRAIN_FIELDS = ("value", "label", "date", "split", "label_source", "language", "campaign")
LABELS = {"fraud_lure", "legitimate", "uncertain"}
OFFICIAL_DOMAINS = ("rbi.org.in", "npci.org.in", "cybercrime.gov.in")


def read_csv(path, fields):
    with Path(path).open(encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        header = reader.fieldnames or []
        if len(header) != len(set(header)) or set(header) != set(fields):
            raise ValueError("Unexpected or duplicate CSV header")
        rows = []
        for row in reader:
            if None in row or None in row.values():
                raise ValueError(f"Malformed CSV record ending on line {reader.line_num}")
            if any(v.strip() for v in row.values()):
                rows.append(row)
        return rows


def calendar(value):
    parsed = date.fromisoformat(value)
    if parsed.isoformat() != value:
        raise ValueError("Use YYYY-MM-DD")
    return parsed


def require(row, names):
    for key in names:
        if not row.get(key, "").strip():
            raise ValueError(f"Missing {key}")


def agreement(rows):
    if not rows or len({r["origin"] for r in rows}) != 1 or rows[0]["origin"] not in {"fixture", "field"}:
        raise ValueError("Supply a single nonempty fixture or field population")
    seen, unresolved = set(), []
    pairs = defaultdict(list)
    languages = Counter()
    for row in rows:
        require(row, MESSAGE_FIELDS[:13])
        key = row["message_id"].strip()
        if key in seen:
            raise ValueError(f"Duplicate message_id: {key}")
        seen.add(key)
        if row["language"] not in LANGUAGES or len(row["value"]) > 8192:
            raise ValueError(f"Invalid language or message length: {key}")
        instant(row["observed_at"])  # require an explicit timezone
        observed = calendar(row["observed_at"][:10])
        dates = [calendar(row[name]) for name in ("date_a", "date_b")]
        if min(dates) < observed:
            raise ValueError(f"Rating predates observation: {key}")
        ratings = sorted((row["reviewer_" + suffix].strip().casefold(), row["label_" + suffix])
                         for suffix in ("a", "b"))
        (a, left), (b, right) = ratings
        if a == b or left not in LABELS or right not in LABELS:
            raise ValueError(f"Two distinct reviewers and valid labels required: {key}")
        resolved = any(row[name].strip() for name in ("adjudicator", "adjudicated_on", "final_label"))
        if resolved:
            reviewer = row["adjudicator"].strip().casefold()
            if not reviewer or reviewer in {a, b}:
                raise ValueError(f"Independent third reviewer required: {key}")
            if (left == right or row["final_label"] not in LABELS
                    or calendar(row["adjudicated_on"]) < max(dates)):
                raise ValueError(f"Invalid adjudication: {key}")
        if left != right:
            require(row, ["disagreement"])
            if not resolved:
                unresolved.append(key)
        languages[row["language"]] += 1
        pairs[a, b].append((left, right))
    summaries = []
    total_equal = 0
    for pair, votes in sorted(pairs.items()):
        n = len(votes)
        left_counts = Counter(a for a, _ in votes)
        right_counts = Counter(b for _, b in votes)
        equal = sum(a == b for a, b in votes)
        total_equal += equal
        expected_numerator = sum(count * right_counts[label] for label, count in left_counts.items())
        denominator = n * n - expected_numerator
        kappa = (equal * n - expected_numerator) / denominator if denominator else None
        summaries.append(dict(reviewers=list(pair), messages=n, matching_labels=equal,
                              observed_agreement=equal / n, cohen_kappa=kappa))
    return dict(origin=rows[0]["origin"], messages=len(rows), matching_labels=total_equal,
                observed_agreement=total_equal / len(rows), by_language=dict(languages),
                unresolved=sorted(unresolved), reviewer_pairs=summaries)


def training_rows(rows):
    summary = agreement(rows)
    if summary["origin"] != "field":
        raise ValueError("Only field records may be exported for model training")
    output = []
    for r in rows:
        label = r["label_a"] if r["label_a"] == r["label_b"] else r["final_label"]
        if label not in {"legitimate", "fraud_lure"}:
            continue
        if r["split"] not in {"fit", "calibration", "test"}:
            raise ValueError(f"Assign a split to {r['message_id']}")
        source = {"message_id": r["message_id"], "source_ref": r["source_ref"],
                  "reviewers": [r["reviewer_a"], r["reviewer_b"]], "adjudicator": r["adjudicator"]}
        output.append(dict(value=r["value"], label=str(int(label == "fraud_lure")),
                           date=r["observed_at"], split=r["split"], language=r["language"],
                           campaign=r["campaign"], label_source=json.dumps(source, ensure_ascii=False)))
    if not output:
        raise ValueError("No resolved binary field labels to export")
    return output


def official(url):
    parts = urlsplit(url)
    host = parts.hostname or ""
    return (parts.scheme == "https" and not any(c.isspace() or c == "\\" or ord(c) < 32 for c in url)
            and not parts.username and not parts.password and parts.port in (None, 443)
            and any(host == base or host.endswith("." + base) for base in OFFICIAL_DOMAINS))


def recovery_register(rows):
    seen = set()
    for row in rows:
        require(row, ("step_id", "incident", "status", "kind"))
        key = row["step_id"].strip()
        if key in seen:
            raise ValueError(f"Duplicate recovery step: {key}")
        seen.add(key)
        if row["kind"] not in {"procedure", "legal", "compensation"}:
            raise ValueError(f"Unknown step kind: {key}")
        if row["official_source_url"] and not official(row["official_source_url"]):
            raise ValueError(f"Expected official HTTPS source: {key}")
        if row["status"] == "pending":
            require(row, ("review_note",))
            if any(row[name] for name in ("step_text", "checked_on", "reviewer")):
                raise ValueError(f"Pending step has sign-off or publishable text: {key}")
            if row["source_date"]:
                calendar(row["source_date"])
        elif row["status"] == "reviewed":
            require(row, ("official_source_url", "source_date", "checked_on", "reviewer", "section", "step_text"))
            if calendar(row["source_date"]) > calendar(row["checked_on"]):
                raise ValueError(f"Review predates source: {key}")
        else:
            raise ValueError(f"Invalid recovery status: {key}")
    return rows


def reviewed_steps(path, incident, today):
    try:
        rows = recovery_register(read_csv(path, RECOVERY_FIELDS))
    except (OSError, ValueError, csv.Error):
        return dict(steps=[], review="invalid source register", pending_count=None, stale_count=None)
    pending = stale = 0
    steps = []
    for row in rows:
        if row["incident"] != incident:
            continue
        if row["status"] == "pending":
            pending += 1
        elif not 0 <= (today - calendar(row["checked_on"])).days <= 90:
            stale += 1
        else:
            steps.append(dict(text=row["step_text"], source=row["official_source_url"],
                              source_date=row["source_date"], source_section=row["section"],
                              source_checked_on=row["checked_on"], human_verified_on=row["checked_on"],
                              reviewer=row["reviewer"], kind=row["kind"], step_id=row["step_id"],
                              review="reviewer attested", stale=False))
    return dict(steps=steps, review="local source register", pending_count=pending, stale_count=stale)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    messages = sub.add_parser("messages")
    messages.add_argument("csv", type=Path)
    messages.add_argument("--training-csv", type=Path)
    sub.add_parser("recovery").add_argument("csv", type=Path)
    args = parser.parse_args()
    try:
        if args.action == "recovery":
            rows = recovery_register(read_csv(args.csv, RECOVERY_FIELDS))
            summary = {"steps": len(rows), "status": dict(Counter(r["status"] for r in rows))}
        else:
            rows = read_csv(args.csv, MESSAGE_FIELDS)
            summary = agreement(rows)
            if args.training_csv:
                output = training_rows(rows)
                with args.training_csv.open("x", encoding="utf-8", newline="") as f:
                    writer = csv.DictWriter(f, fieldnames=TRAIN_FIELDS)
                    writer.writeheader()
                    writer.writerows(output)
                summary["training_rows"] = len(output)
        print(json.dumps(summary, indent=2, sort_keys=True))
    except (OSError, ValueError, csv.Error) as exc:
        parser.exit(2, f"{exc}\n")


if __name__ == "__main__":
    main()

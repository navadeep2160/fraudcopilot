"""Score a team-annotated method bank against three evidence presentation modes."""

import argparse
import csv
import json
from pathlib import Path
import time


def grade(report, question, mode):
    method = question["method"]
    body = report["deep_graph"]["methods"].get(method, {})
    wanted = {int(question["offset"])}
    before = time.perf_counter()
    if mode == "prefix":
        candidate = {r["offset"] for r in body.get("instructions", [])[:8]}
    elif mode == "site-centred":
        candidate = {
            s["offset"]
            for w in report["deep_graph"]["witnesses"]
            for s in w["path"]
            if s["from"] == method
        }
    else:
        review = report["local_review"]
        if review["status"] != "reviewed":
            return None
        candidate = {c["offset"] for c in review["claims"] if c["method"] == method}
    return {
        "found": int(bool(wanted & candidate)),
        "off_gold_sites": len(candidate - wanted),
        "returned_sites": len(candidate),
        "scoring_seconds": time.perf_counter() - before,
    }


def run(bank, output):
    with bank.open(newline="") as stream:
        questions = list(csv.DictReader(stream))
    if len(questions) != 50 or len({r["question"] for r in questions}) != 50:
        raise ValueError("Supply 50 distinct independently annotated questions")
    results = []
    for q in questions:
        if not q["annotator"].strip():
            raise ValueError("Missing independent annotator")
        rep = json.loads((bank.parent / q["report"]).read_text())
        if rep["sha256"] != q["apk_sha256"]:
            raise ValueError("Question and dossier mismatch")
        for mode in ("prefix", "site-centred", "model-assisted"):
            measured = grade(rep, q, mode)
            results.append(
                dict(
                    question=q["question"],
                    condition=mode,
                    status="measured" if measured else "NOT YET MEASURED",
                    **(measured or {}),
                )
            )
    output.write_text(json.dumps(results, indent=2) + "\n")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("bank", type=Path)
    p.add_argument("output", type=Path)
    args = p.parse_args()
    run(args.bank, args.output)

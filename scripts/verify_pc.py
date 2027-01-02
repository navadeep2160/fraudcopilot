"""Exercise the installed citizen service, guest and analyst model through HTTP."""

import argparse
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import time
from urllib.parse import urlsplit

import httpx
import qrcode

from acceptance_live import exercise
from replay_worker_restart import service


def inspect_case(client, data, key=None):
    start = time.monotonic()
    job = client.post("/api/jobs", json=data).raise_for_status().json()
    path = "/api/jobs/" + job["id"]
    headers = {"X-Job-Token": job["token"]}
    events = client.get(path + "/events", headers=headers).raise_for_status()
    states = [
        json.loads(line[6:])["state"]
        for line in events.text.splitlines()
        if line.startswith("data: ")
    ]
    if states != ["queued", "running", "complete"]:
        raise RuntimeError(f"Unexpected job transitions {states}")
    report = (
        client.get(path + "/report.json", headers=headers).raise_for_status().json()
    )
    graph = report.get("code_excerpt", {})
    methods = graph.get("methods", {}).values()
    item = {
        "sha256": report["sha256"],
        "guest": report["guest_status"],
        "model_loaded": bool(report.get("model")),
        "verdict": report["risk"]["verdict"],
        "methods_with_cfg": sum(bool(m["cfg"]) for m in methods),
        "invoke_ast_nodes": sum(
            len((m["ast"] or {}).get("children", [])) for m in methods
        ),
        "witnesses": len(graph.get("witnesses", [])),
        "job_seconds": round(time.monotonic() - start, 3),
    }
    if key:
        headers["X-Case-Key"] = key
        started = time.monotonic()
        review = (
            client.post(path + "/code-review", headers=headers, timeout=650)
            .raise_for_status()
            .json()
        )
        allowed = {
            (w["evidence_id"], n["from"], n["offset"])
            for w in graph["witnesses"]
            for n in w["path"]
        }
        claims = review.get("claims", [])
        verified = all(
            (c["evidence_id"], c["method"], c["offset"]) in allowed for c in claims
        )
        item["analyst_review"] = {
            "status": review["status"],
            "model": review.get("model"),
            "accepted_citations": len(claims),
            "all_accepted_coordinates_verified": verified,
            "rejected": review.get("rejected"),
            "additional_tool_reads": review.get("reads"),
            "seconds": round(time.monotonic() - started, 3),
        }
        if not verified:
            raise ValueError("Analyst citation outside the supplied evidence")
    return item


def run(client, args):
    key = os.environ.get("FC_CASE_KEY") if args.require_llm else None
    if args.require_llm and not key:
        raise ValueError("FC_CASE_KEY must match the installed service")
    output = {}
    if args.cohort:
        for line in (args.cohort / "SHA256SUMS").read_text().splitlines():
            digest, name = line.split(None, 1)
            path = args.cohort / Path(name.strip().lstrip("*")).name
            raw = path.read_bytes()
            if hashlib.sha256(raw).hexdigest() != digest:
                raise ValueError(f"Unexpected bytes in {path.name}")
            try:
                item = inspect_case(
                    client, {"kind": "apk", "file": base64.b64encode(raw).decode()}
                )
            except (httpx.HTTPError, ValueError, RuntimeError, KeyError) as exc:
                item = {"sha256": digest, "error": type(exc).__name__}
            output[path.name] = item
    else:
        item = inspect_case(
            client,
            {
                "kind": "apk",
                "file": "".join(
                    Path("tests/fixtures/inventory.b64").read_text().split()
                ),
            },
            key,
        )
        output["signed_fixture"] = item
        model_checks = {}
        for kind, value in {
            "url": "https://sbi.bank.in",
            "message": "Please share your OTP",
            "offer": "Forward funds for a fee",
            "upi": "upi://pay?pa=demo@invalid&am=1&cu=INR",
        }.items():
            report, seconds = exercise(
                client, {"kind": kind, "value": value, "language": "en"}
            )
            output[kind] = {"verdict": report["risk"]["verdict"], "seconds": seconds}
            if kind in {"url", "message", "offer"}:
                reference = report["result"].get("historical_reference") or {}
                model_checks[kind] = reference.get(
                    "status"
                ) == "historical estimate" and bool(reference.get("model_sha256"))
            else:
                output[kind]["field_model"] = report["result"]["model"]["status"]
        picture = io.BytesIO()
        qrcode.make("upi://pay?pa=example@invalid&am=5&cu=INR").save(
            picture, format="PNG"
        )
        qr, _ = exercise(
            client,
            {"kind": "qr", "file": base64.b64encode(picture.getvalue()).decode()},
        )
        output["qr"] = qr["result"]["image_model"]
        model_checks["qr"] = (
            output["qr"]["status"] == "ran" and output["qr"]["decoded"] >= 1
        )
        recovery, _ = exercise(
            client,
            {
                "kind": "recovery",
                "value": "financial_fraud",
                "description": "I do not recognise a transfer",
                "transaction_date": "2027-01-01",
                "bank_type": "commercial",
                "classification": "bank_fault",
            },
        )
        output["recovery"] = {
            "topic": recovery["result"].get("topic_suggestion"),
            "source": recovery["result"]["framework"].get("primary_source"),
        }
        model_checks["support"] = bool(
            (output["recovery"]["topic"] or {}).get("topic")
            and output["recovery"]["source"]
        )
        output["required_model_checks"] = model_checks
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(output, indent=2) + "\n")
    print(args.out)
    if args.cohort:
        return bool(output) and all(
            v.get("guest") == "inspected" for v in output.values()
        )
    return bool(
        all(model_checks.values())
        and item["guest"] == "inspected"
        and item["model_loaded"]
        and item["methods_with_cfg"]
        and item["invoke_ast_nodes"]
        and (
            not args.require_llm
            or (
                item["analyst_review"]["status"] == "reviewed"
                and item["analyst_review"]["accepted_citations"] > 0
            )
        )
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--url",
        help="Running loopback service; otherwise start a disposable local worker",
    )
    parser.add_argument(
        "--cohort", type=Path, help="Directory from fetch_fdroid.py with SHA256SUMS"
    )
    parser.add_argument("--require-llm", action="store_true")
    parser.add_argument("--out", type=Path, default=Path("workspace/pc-check.json"))
    args = parser.parse_args()
    if args.cohort and args.require_llm:
        parser.error("Use the signed fixture for the analyst acceptance check")
    if args.url:
        if urlsplit(args.url).hostname not in {"localhost", "127.0.0.1", "::1"}:
            parser.error("Use a loopback service")
        with httpx.Client(base_url=args.url, timeout=150, trust_env=False) as client:
            ok = run(client, args)
    else:
        with (
            tempfile.TemporaryDirectory() as tmp,
            service(Path(tmp) / "check.sqlite", 120) as (client, _),
        ):
            ok = run(client, args)
    if not ok:
        raise SystemExit("Incomplete check. Inspect the receipt for the failed stage.")


if __name__ == "__main__":
    main()

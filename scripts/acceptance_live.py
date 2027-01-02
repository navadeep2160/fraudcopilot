"""Exercise the real loopback HTTP service. Supply an independently obtained benign APK."""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import io
import json
import math
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time

import httpx
import qrcode


def exercise(client, data):
    started = time.monotonic()
    job = client.post("/api/jobs", json=data).raise_for_status().json()
    url = "/api/jobs/" + job["id"]
    headers = {"X-Job-Token": job["token"]}
    # SSE must deliver the real queue transitions and terminate.
    stream = client.get(url + "/events", headers=headers).raise_for_status()
    states = [
        json.loads(line[6:])["state"]
        for line in stream.text.splitlines()
        if line.startswith("data: ")
    ]
    report = client.get(url + "/report.json", headers=headers).raise_for_status().json()
    elapsed = time.monotonic() - started
    assert states == ["queued", "running", "complete"], states
    assert report.get("evidence") and report.get("risk"), report
    return report, round(elapsed, 3)


def run(client, apk, receipt):
    buf = io.BytesIO()
    qrcode.make("upi://pay?pa=demo@invalid&pn=Training&am=125&cu=INR").save(
        buf, format="PNG"
    )
    cases = {
        "hindi_message": {
            "kind": "message",
            "language": "hi",
            "value": "आपका खाता बंद हो जाएगा। अभी अपना OTP भेजें।",
        },
        "url": {"kind": "url", "value": "https://sbi.bank.in.example.invalid"},
        "upi": {"kind": "upi", "value": "upi://pay?pa=demo@invalid&am=125&cu=INR"},
        "upi_qr": {"kind": "qr", "file": base64.b64encode(buf.getvalue()).decode()},
        "offer": {
            "kind": "offer",
            "value": "Pay a registration fee to receive and forward funds.",
        },
        "prior_recovery": {
            "kind": "recovery",
            "value": "financial_fraud",
            "transaction_date": "2026-12-31",
            "bank_type": "commercial",
            "classification": "third_party_breach",
            "working_days_after_alert": 3,
        },
        "amended_recovery": {
            "kind": "recovery",
            "value": "financial_fraud",
            "transaction_date": "2027-01-01",
            "bank_type": "commercial",
            "classification": "third_party_breach",
            "days_to_bank": 5,
        },
        "signed_fixture": {
            "kind": "apk",
            "file": "".join(Path("tests/fixtures/inventory.b64").read_text().split()),
        },
    }
    if apk:
        raw = apk.read_bytes()
        assert hashlib.sha256(raw).hexdigest() == receipt["sha256"]
        cases["external_apk"] = {"kind": "apk", "file": base64.b64encode(raw).decode()}
    output = {
        "scope": "Local HTTP worker. Constructed inputs except the identified external APK.",
        "external_source": receipt,
        "cases": {},
    }
    for name, data in cases.items():
        report, elapsed = exercise(client, data)
        obs = {
            "seconds": elapsed,
            "verdict": report["risk"]["verdict"],
            "evidence_count": len(report["evidence"]),
        }
        if data["kind"] == "apk":
            assert report.get("guest_status") == "inspected" and report.get("model"), (
                report
            )
            assert report["code_excerpt"]["witnesses"]
            obs["verified_invoke_sites"] = len(report["code_excerpt"]["witnesses"])
            for k in ("sha256", "guest_checks", "static_counts", "model"):
                obs[k] = report[k]
        if data["kind"] == "qr":
            assert report["result"]["codes"][0]["result"]["kind"] == "upi_payment"
        if data["kind"] == "recovery":
            fw = report["result"]["framework"]
            assert fw["observations"] and fw["primary_source"]
            obs.update(regime=fw["regime"], clauses=fw["clauses"])
        output["cases"][name] = obs
    with ThreadPoolExecutor(max_workers=50) as pool:
        durations = sorted(
            pool.map(
                lambda i: exercise(
                    client, cases[("url", "upi", "hindi_message")[i % 3]]
                )[1],
                range(50),
            )
        )
    output["concurrent_small_requests"] = {
        "count": len(durations),
        "p50_seconds": durations[24],
        "p95_seconds": durations[math.ceil(len(durations) * 0.95) - 1],
        "max_seconds": durations[-1],
        "under_one_second": sum(v < 1 for v in durations),
        "measurement": "POST through SSE completion and report JSON",
    }
    return output


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--benign", type=Path)
    p.add_argument("--receipt", type=Path)
    p.add_argument("--out", type=Path, required=True)
    a = p.parse_args()
    if bool(a.benign) != bool(a.receipt):
        p.error("--benign and --receipt are a pair")
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        listener.listen()
        with subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "fraudcopilot.live.app:create_app",
                "--factory",
                "--fd",
                str(listener.fileno()),
                "--no-access-log",
            ],
            pass_fds=(listener.fileno(),),
            env={
                **os.environ,
                "FC_CASE_KEY": secrets.token_urlsafe(32),
                "FC_LIVE_DB": tmp + "/jobs.sqlite",
            },
        ) as process:
            try:
                with httpx.Client(
                    base_url=f"http://127.0.0.1:{port}", trust_env=False, timeout=150
                ) as c:
                    c.get("/health").raise_for_status()
                    result = run(
                        c,
                        a.benign,
                        json.loads(a.receipt.read_text()) if a.receipt else None,
                    )
                    a.out.write_text(
                        json.dumps(result, indent=2, ensure_ascii=False) + "\n"
                    )
            finally:
                process.terminate()


if __name__ == "__main__":
    main()

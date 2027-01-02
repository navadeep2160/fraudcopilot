"""Replay identical live inputs with and without the frozen model pack."""

import argparse
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
from unittest.mock import patch

import qrcode
from acceptance_live import exercise
from replay_worker_restart import service


def qr(text):
    b = io.BytesIO()
    qrcode.make(text).save(b, format="PNG")
    return dict(kind="qr", file=base64.b64encode(b.getvalue()).decode())


def query(kind, value, **rest):
    return {"kind": kind, "value": value, **rest}


u = "upi://pay?pa=demo@invalid&pn=Training&am=125&cu=INR"


def inputs(raw):
    return {
        "apk": dict(kind="apk", file=base64.b64encode(raw).decode()),
        "neutral offer": query("offer", "Read the job description."),
        "two-lead offer": query(
            "offer", "Pay a registration fee to receive and forward funds."
        ),
        "upi125": query("upi", u),
        "upi425": query("upi", u.replace("125", "425")),
        "qrupi": qr(u),
        "root": query("url", "https://sbi.bank.in/"),
        "lookalike": query("url", "https://sbi.bank.in.example.invalid/"),
        "qrurl": qr("https://sbi.bank.in.example.invalid/"),
        "deep": query("url", "https://example.org/payment/verify"),
        "sms appointment": query(
            "message", "Your appointment is tomorrow.", language="en"
        ),
        "sms prize": query("message", "Claim your free prize now!", language="en"),
        "hindi": query(
            "message", "आपका खाता बंद हो जाएगा। अभी अपना OTP भेजें।", language="hi"
        ),
        "prior": query(
            "recovery",
            "financial_fraud",
            description="I lost my debit card",
            transaction_date="2026-12-31",
            bank_type="commercial",
            classification="third_party_breach",
            working_days_after_alert=3,
        ),
        "amended": query(
            "recovery",
            "financial_fraud",
            description="I lost my debit card",
            transaction_date="2027-01-01",
            bank_type="commercial",
            classification="third_party_breach",
            days_to_bank=5,
        ),
    }


def obs(r, t):
    o = r.get("result", {})
    o = o["codes"][0]["result"] if o.get("codes") else o
    m = (
        r.get("model")
        if t == "apk"
        else o.get("historical_reference") or o.get("topic_suggestion")
    ) or {}
    return dict(
        verdict=r["risk"]["verdict"],
        points=r["risk"]["score"],
        hist=m.get("score", m.get("topic", m.get("status"))),
        status=o.get("status"),
        findings=[f["code"] for f in o.get("findings", [])],
        leads=[f["signal"] for f in o.get("leads", [])],
        amount=o.get("fields", {}).get("am"),
        regime=(o.get("framework") or {}).get("regime"),
        ev=len(r["evidence"]),
        sites=len(r.get("code_excerpt", {}).get("witnesses", [])),
        guest=r.get("guest_status"),
    )


def compare(inputs_by_name, enabled):
    env = dict(os.environ)
    for key in (
        "FC_FUSION_MODEL",
        "FC_FIELD_MODEL",
        "FC_URL_MODEL",
        "FC_UPI_MODEL",
        "FC_OFFER_MODEL",
        "FC_MESSAGE_MODEL",
        "FC_RECOVERY_REGISTER",
        "FC_LOCAL_MODEL",
    ):
        env.pop(key, None)
    if not enabled:
        env.pop("FC_REFERENCE_MODELS", None)
    with patch.dict(os.environ, env, clear=True), tempfile.TemporaryDirectory() as td:
        with service(Path(td) / "jobs.sqlite", 120) as (client, _):
            reports = {}
            for name, data in inputs_by_name.items():
                report, _ = exercise(client, data)
                reports[name] = obs(report, name)
            return reports


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--apk", required=True, type=Path)
    p.add_argument("--out", required=True, type=Path)
    args = p.parse_args()
    if not os.getenv("FC_REFERENCE_MODELS"):
        p.error("Configure the model pack for the enabled run")
    raw = args.apk.read_bytes()
    cases = inputs(raw)
    output = {key: compare(cases, key == "on") for key in ("on", "off")}
    output["apk_sha256"] = hashlib.sha256(raw).hexdigest()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(output, indent=2, ensure_ascii=False) + "\n")

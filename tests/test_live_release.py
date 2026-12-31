import base64
from datetime import date
import hashlib
import time
import pytest
from fastapi.testclient import TestClient
from fraudcopilot.live.app import create_app
from fraudcopilot.shield.rbi import assess_case
from fraudcopilot.dyn.guest import checked_result


def test_live_job_access_and_export(tmp_path):
    with TestClient(create_app(tmp_path / "j.sqlite", "p" * 24)) as c:
        assert (
            c.post("/api/jobs", json={"kind": "apk", "file": "Zm9v"}).status_code == 422
        )
        job = c.post(
            "/api/jobs", json={"kind": "url", "value": "https://example.invalid/a"}
        ).json()
        path = "/api/jobs/" + job["id"]
        assert c.get(path).status_code == 404
        hdr = {"X-Job-Token": job["token"]}
        for i in range(100):
            if c.get(path, headers=hdr).json()["state"] == "complete":
                break
            time.sleep(0.025)
        assert c.get(path + "/report.pdf", headers=hdr).content.startswith(b"%PDF")
        assert "complete" in c.get(path + "/events", headers=hdr).text
        assert c.post(path + "/save", headers=hdr).status_code == 403
        key = {"X-Case-Key": "p" * 24}
        case = c.post(path + "/save", headers={**hdr, **key}).json()["case_id"]
        assert case in c.get("/api/analyst/queue", headers=key).json()["queue"]
        summary = c.get("/api/analyst/cases/" + case, headers=key).json()
        assert summary["evidence"] and "result" not in summary
        assert "example.invalid" not in str(summary)
        assert c.get("/api/analyst/drift", headers=key).json()["rows"][0]["count"] == 1
        full = c.post(
            path + "/save", headers={**hdr, **key, "X-Retain-Details": "yes"}
        ).json()["case_id"]
        assert c.get("/api/analyst/cases/" + full, headers=key).json()["result"]


@pytest.mark.parametrize(
    "loss,days,expected",
    [(10000, 5, "8500.00"), (50000, 5, "25000.00"), (50001, 5, None), (10000, 6, None)],
)
def test_rbi_boundary(loss, days, expected):
    r = assess_case(
        dict(
            transaction_date="2027-01-01",
            bank_type="commercial",
            classification="customer_negligence",
            days_to_bank=days,
            days_to_portal_or_1930=5,
            gross_loss=loss,
            recovered=0,
            customer_type="individual",
            prior_lifetime_claim=False,
            bank_confirmed_bona_fide=True,
        )
    )
    assert r["estimate_inr"] == expected
    assert "76T(1)" in r["clauses"]


def test_legacy_and_scope():
    r = assess_case(
        dict(
            transaction_date="2026-12-31",
            bank_type="commercial",
            classification="third_party_breach",
            working_days_after_alert=3,
        )
    )
    assert r["regime"] == "before 2027" and r["observations"]
    assert assess_case(dict(transaction_date="2027-01-01", bank_type="wallet"))[
        "unknown"
    ]


def test_guest_rejects_missing_attestation():
    with pytest.raises(ValueError):
        checked_result("FC_RESULT {}", "0" * 64, 90)


def test_evidence_pack_rejects_modified_content(tmp_path):
    body = {
        "incident_at": "2026-12-31T12:00:00+05:30",
        "amount": "500",
        "attachments": [
            {
                "name": "receipt.txt",
                "content": "YQ==",
                "sha256": hashlib.sha256(b"a").hexdigest(),
            }
        ],
    }
    with TestClient(create_app(tmp_path / "demo.sqlite")) as c:
        assert c.post("/api/evidence-pack/pdf", json=body).content.startswith(b"%PDF")
        assert (
            c.post("/api/evidence-pack/json", json=body).json()["attachment_inventory"][
                0
            ]["bytes"]
            == 1
        )
        body["attachments"][0]["content"] = "Yg=="
        assert c.post("/api/evidence-pack/json", json=body).status_code == 422


def test_model_absence_preserves_successful_vm_findings(monkeypatch, tmp_path):
    from fraudcopilot.dyn import guest
    from fraudcopilot.features import definitions

    monkeypatch.setattr(
        guest,
        "inspect",
        lambda raw, digest: dict(
            entries=2, methods=0, dex=0, sites=[], features=[0] * len(definitions())
        ),
    )
    monkeypatch.setenv("FC_REFERENCE_MODELS", str(tmp_path))
    result = guest.assess_apk(b"authored unit input")
    assert (
        result["guest_status"] == "inspected"
        and result["reference_status"] == "missing or incompatible"
    )
    assert result["risk"]["verdict"] == "Needs Verification"

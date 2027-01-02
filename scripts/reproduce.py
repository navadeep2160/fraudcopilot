"""Regenerate the demo, case counts, tables and study materials from hashed inputs."""

import base64
import csv
import json
import os
from pathlib import Path
import tempfile
from datetime import date
from verify_inputs import ROOT, verify
from fraudcopilot.cases import Cases
from fraudcopilot.re.investigate import investigate
from fraudcopilot.shield.citizen import assess, offer, recovery

MISSING = "NOT YET MEASURED"


def dump(path, obj):
    path.write_text(
        json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False)
        + "\n"
    )


def reproduce(out):
    from plot_results import plot
    from case_comparison import compare

    hashes = verify()
    out.mkdir(parents=True, exist_ok=True)
    plot(ROOT / "reports/sliding_full.csv", out / "historical_drift.svg")
    paired = os.getenv("FC_PAIRED_CASES")
    if paired:
        compare(Path(paired), out / "paired")
    inputs = os.getenv("FC_REFERENCE_INPUTS")
    if inputs:
        from rebuild_reference_models import rebuild, verify_refit

        source = Path(inputs)
        reference = out / "models"
        registry = rebuild(source, source / "url_features.json", reference)
        pinned = json.loads((ROOT / "data/demo/reference_registry.json").read_text())
        frozen = Path(os.getenv("FC_REFERENCE_MODELS") or source.parent / "models")
        receipt = verify_refit(registry,pinned,reference,frozen)
        (out/"refit.json").write_text(json.dumps(receipt,indent=2,sort_keys=True)+"\n")
        exact = all(entry["byte_identical"] for entry in receipt.values())
        os.environ["FC_REFERENCE_MODELS"] = str((reference if exact else frozen).resolve())
    with tempfile.TemporaryDirectory() as tmp:
        place = Path(tmp)
        apk = place / "inventory.apk"
        apk.write_bytes(
            base64.b64decode((ROOT / "tests/fixtures/inventory.b64").read_text())
        )
        investigation = investigate(
            str(apk),
            str(place / "out"),
            str(place / "work"),
            use_jadx=False,
            use_apktool=False,
        )
        store = Cases(place / "cases.db")
        key = store.save(investigation, "reproduction")
        case = {
            "sha256": investigation["sha256"],
            "band": investigation["risk"]["band"],
            "outcome": investigation["risk"]["outcome"],
            "signature": investigation["features"].get("signature"),
            "asset_children": len(investigation["stages"].get("children", [])),
            "methods": len(investigation["deep_graph"]["methods"]),
            "witnesses": len(investigation["deep_graph"]["witnesses"]),
            "evidence_count": len(investigation["evidence"]),
            "queue": key in store.queue(),
            "audit_valid": store.verify(),
            "llm": investigation["local_review"]["status"],
            "historical_model": investigation["features"].get("historical_reference"),
        }
        citizens = [
            {"id": c["id"], "result": assess(c["kind"], c["value"], c.get("language"))}
            for c in json.loads((ROOT / "data/demo/cases.json").read_text())
        ]
        import qrcode

        qr = place / "code.png"
        payload = "https://example.org/services/payment"
        qrcode.make(payload).save(qr)
        citizens.extend(
            [
                {"id": "qr", "result": assess("qr", str(qr))},
                {"id": "offer", "result": offer("Offer requests a registration fee")},
                {
                    "id": "recovery",
                    "result": recovery("upi_dispute", date(2026, 12, 26), "My bank transfer is pending"),
                },
            ]
        )
    dump(out / "demo.json", {"input_hashes": hashes, "apk": case, "citizen": citizens})
    references = json.loads((ROOT / "data/demo/reference_registry.json").read_text())
    field = os.getenv("FC_EVALUATION_CSV")
    fields = [
        ("APK detection by family", "Independently adjudicated APK family holdout"),
        ("Benign false alarms", "Dated benign APK cohort"),
        ("Month-by-month performance", "Independent dated predictions"),
        ("Selective risk and referral", "Labelled representative cases"),
        ("Tier latency and routing", "Representative intake capture"),
        (
            "Metadata vs full tiers and scenario ablations",
            "Paired independent case outcomes",
        ),
        ("LLM ablation", "Team model and annotated gold sites"),
    ]
    if field:
        from evaluate import report

        from fraudcopilot.eval.admission import verify_field_register
        register = os.getenv("FC_FIELD_REGISTER")
        if not register:
            raise ValueError("Supply FC_FIELD_REGISTER for a field performance claim")
        verified = verify_field_register(Path(field), register)
        report(Path(field), out / "field", "family")
        dump(out / "field" / "provenance.json", verified)
    comparisons = [
        ("APK baseline demo", case["band"], "Authored signed APK"),
        (
            "Deep static coverage",
            str(case["methods"]) + " methods",
            "Authored signed APK",
        ),
        (
            "Review queue",
            "queued" if case["queue"] else "closed",
            "Authored signed APK",
        ),
    ]
    for name, needs in fields:
        available = field and name in {
            "APK detection by family",
            "Month-by-month performance",
            "Selective risk and referral",
        }
        comparisons.append((name, "field/metrics.csv" if available else MISSING, needs))
    with (out / "results.csv").open("w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["measurement", "result", "population_or_dependency"])
        writer.writerows(comparisons)
    lines = [
        "# Reproduced evaluation",
        "",
        "| Measurement | Result | Population or dependency |",
        "|---|---|---|",
    ]
    lines.extend("| " + " | ".join(r) + " |" for r in comparisons)
    lines.extend(
        [
            "",
            "## Historical models",
            "",
            "| Task | Training examples | Model digest |",
            "|---|---:|---|",
        ]
    )
    lines.extend(
        f"| {v['task']} | {v['training_examples']} | `{v['model_sha256']}` |"
        for v in references.values()
    )
    lines.extend(
        [
            "",
            "The historical table records a fitted reference pack. Set FC_REFERENCE_INPUTS to rebuild and verify the weights. Field accuracy remains unmeasured.",
        ]
    )
    (out / "results.md").write_text("\n".join(lines) + "\n")
    with (out / "analyst_study.csv").open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(
            [
                "reviewer",
                "case_id",
                "condition",
                "task",
                "started_at",
                "completed_at",
                "correct_citation",
                "unsupported_claim",
                "rubric_note",
            ]
        )
        for condition in ("prefix", "site-centred", "model-assisted"):
            w.writerow(
                [
                    "",
                    "",
                    condition,
                    "Locate and cite the adjudicated method and byte offset",
                    "",
                    "",
                    "",
                    "",
                    "",
                ]
            )
    (out / "method_bank.csv").write_text(
        "question,report,apk_sha256,method,offset,annotator\n"
    )


if __name__ == "__main__":
    reproduce(Path("results/generated"))

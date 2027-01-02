"""Minimise citizen data retained in the analyst's default saved case."""

from copy import deepcopy
import hashlib
import json


def case_summary(report):
    risk = report["risk"]
    result = {
        key: deepcopy(value)
        for key, value in report.items()
        if key
        in {
            "kind",
            "sha256",
            "model",
            "field_model",
            "isolation",
            "static_counts",
            "guest_status",
            "guest_checks",
        }
    }
    result["risk"] = {
        key: deepcopy(risk[key])
        for key in ("band", "verdict", "score", "outcome", "drivers", "versions", "coverage_status", "assessment_scope")
        if key in risk
    }
    result["evidence"] = [
        {
            key: e[key]
            for key in ("id", "source", "type", "supports", "points", "confidence")
            if key in e
        }
        for e in report.get("evidence", [])
    ]
    # Keep distinct original reports distinguishable after removal of submitted text.
    result["original_report_sha256"] = hashlib.sha256(
        json.dumps(
            report, sort_keys=True, ensure_ascii=False, separators=(",", ":")
        ).encode()
    ).hexdigest()
    result["retention"] = (
        "Summary only. Original text, URLs, payment fields, excerpts and free-text findings were omitted."
    )
    return result

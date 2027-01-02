import json
from fraudcopilot.dyn.trace_import import attach
from fraudcopilot.evidence import EvidenceStore


def test_import_is_bound_and_atomic(tmp_path):
    digest = "a" * 64
    trace = tmp_path / "trace.json"
    data = {
        "apk_sha256": digest,
        "source": "fixture",
        "collected_at": "2020-01-01T10:00:00Z",
        "events": [
            {"kind": "UI", "location": "screen", "observation": "fixture opened"}
        ],
    }
    trace.write_text(json.dumps(data))
    s = EvidenceStore()
    assert attach(trace, digest, s)["status"] == "imported"
    assert s.all()[0].source == "imported_dynamic"
    assert attach(trace, "b" * 64, EvidenceStore())["status"] == "rejected"
    data["events"].append({})
    trace.write_text(json.dumps(data))
    s = EvidenceStore()
    assert attach(trace, digest, s)["status"] == "rejected"
    assert [e.type for e in s.all()] == ["failure"]

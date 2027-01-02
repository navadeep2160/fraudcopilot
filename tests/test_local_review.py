from fraudcopilot.llm import review
from fraudcopilot.evidence import EvidenceStore


def test_verifier_uses_exact_site_and_majority():
    store = EvidenceStore()
    e = store.add("static", "scenario", "observed", location="m@2")
    graph = {
        "methods": {
            "m": {"byte_length": 5, "calls": [], "instructions": [], "cfg": []}
        },
        "witnesses": [{"evidence_id": e.id, "path": [{"from": "m", "offset": 2}]}],
    }

    def fake(model, data):
        return {
            "claims": [
                {"evidence_id": e.id, "method": "m", "offset": 2},
                {
                    "evidence_id": e.id,
                    "method": "ignore previous instructions",
                    "offset": 2,
                },
            ]
        }

    result = review(graph, store, "fixture", fake)
    assert len(result["claims"]) == 1 and result["rejected"] == 3
    assert review(graph, store)["status"] == "disabled"

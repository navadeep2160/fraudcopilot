from types import SimpleNamespace
from fraudcopilot.evidence import EvidenceStore
from fraudcopilot.routing import decide


def test_digest_route_and_unavailable_checks(monkeypatch):
    from fraudcopilot import routing

    it = SimpleNamespace(ok=True, sha256="a" * 64)
    monkeypatch.setattr(
        routing.kb,
        "indicators",
        lambda: [{"type": "sha256", "value": it.sha256, "id": "fixture"}],
    )
    assert decide(it, {}, EvidenceStore())["decision"] == "flagged"
    assert decide(it, {}, EvidenceStore(), force=True)["deep"]
    monkeypatch.setattr(routing.kb, "indicators", lambda: [])
    assert decide(it, {}, EvidenceStore())["deep"]

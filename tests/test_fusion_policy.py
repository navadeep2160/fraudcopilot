from fraudcopilot.evidence import EvidenceStore
from fraudcopilot.fusion import fuse


def test_duplicate_model_evidence_cannot_exceed_global_cap():
    s = EvidenceStore()
    for _ in range(4):
        s.add("ml", "model_score", "high", points=80)
    assert fuse(s).score <= 25


def test_failed_checks_escalate_after_scoring():
    for pts in (0, 39, 40, 70, 100):
        s = EvidenceStore()
        s.add("rule", "rule_hit", "observation", points=pts)
        before = fuse(s)
        s.add("static", "failure", "unreadable", location="asset")
        after = fuse(s)
        assert after.band != "Low-indicators"
        assert after.score >= before.score
        assert after.not_observed == ["asset: unreadable"]

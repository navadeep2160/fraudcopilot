import sqlite3
from fraudcopilot.cases import Cases


def test_case_retry_label_and_audit(tmp_path):
    db = Cases(tmp_path / "cases.db")
    report = {
        "risk": {"band": "Needs Verification", "outcome": "escalated"},
        "evidence": [],
    }
    key = db.save(report, "reviewer")
    assert db.save(report, "reviewer") == key and db.queue() == [key]
    db.label(key, "reviewer", "benign", "independent adjudication")
    assert db.queue() == [] and db.verify()
    with sqlite3.connect(db.path) as conn:
        conn.execute("UPDATE cases SET review=1")
    assert not db.verify()

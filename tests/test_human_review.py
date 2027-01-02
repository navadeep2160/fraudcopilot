import csv
from datetime import date
import pytest
from fraudcopilot.shield.human_review import (
    MESSAGE_FIELDS, RECOVERY_FIELDS, agreement, read_csv, recovery_register, training_rows,
)
from fraudcopilot.shield.citizen import recovery

TODAY = date(2026, 12, 27)


def fixture_rows():
    # Invented texts and invented votes. They test the workflow, not reviewer ability.
    examples = [
        ("en", "The library opens at nine.", "legitimate", "legitimate"),
        ("hi", "राशि पाने के लिए अपना पिन भेजें।", "fraud_lure", "fraud_lure"),
        ("te", "రేపు గ్రంథాలయానికి రావచ్చు.", "legitimate", "legitimate"),
        ("hinglish", "Refund ke liye apna PIN share karo.", "fraud_lure", "fraud_lure"),
        ("en", "Please call about the request.", "uncertain", "legitimate"),
    ]
    records = []
    for i, (language, text, a, b) in enumerate(examples):
        row = dict.fromkeys(MESSAGE_FIELDS, "")
        row.update(
            message_id=f"fixture-{i}", origin="fixture", value=text, language=language,
            campaign=f"example-{i}", observed_at="2026-12-24T10:00:00+05:30",
            source_ref=f"authored-{i}", reviewer_a="A", reviewer_b="B",
            date_a="2026-12-25", date_b="2026-12-25", label_a=a, label_b=b,
            disagreement="Insufficient sender context" if a != b else "",
        )
        records.append(row)
    return records


def test_five_invented_messages_and_unresolved_disagreement():
    rows = fixture_rows()
    result = agreement(rows)
    assert result["origin"] == "fixture"
    assert (result["messages"], result["matching_labels"], result["observed_agreement"]) == (5, 4, .8)
    assert result["reviewer_pairs"][0]["cohen_kappa"] == pytest.approx(2/3)
    assert result["unresolved"] == ["fixture-4"]
    assert result["by_language"] == {"en": 2, "hi": 1, "te": 1, "hinglish": 1}
    with pytest.raises(ValueError, match="field"):
        training_rows(rows)


@pytest.mark.parametrize(("column", "value"), [
    ("language", "invalid"), ("reviewer_b", "A"), ("observed_at", "2026-12-24"),
    ("date_a", "2020-12-25"), ("message_id", "fixture-1"), ("label_a", "unknown"),
    ("origin", "field"), ("value", "   "),
])
def test_malformed_or_mixed_message_rows_fail(column, value):
    rows = fixture_rows()
    rows[0][column] = value
    with pytest.raises(ValueError):
        agreement(rows)


def test_unanimous_constant_labels_have_undefined_kappa():
    assert agreement(fixture_rows()[:1])["reviewer_pairs"][0]["cohen_kappa"] is None


def test_pair_orientation_and_adjudication_for_field_export():
    rows = fixture_rows()
    for r in rows:
        r.update(origin="field", split="fit")
    r = rows[-1]
    r["reviewer_a"], r["reviewer_b"] = r["reviewer_b"], r["reviewer_a"]
    assert len(training_rows(rows)) == 4
    r.update(adjudicator="A", adjudicated_on="2026-12-26", final_label="legitimate")
    with pytest.raises(ValueError, match="third"):
        agreement(rows)
    r.update(adjudicator="C")
    assert agreement(rows)["unresolved"] == []
    exported = training_rows(rows)
    assert len(exported) == 5 and exported[-1]["label"] == "0"
    assert "C" in exported[-1]["label_source"]
    assert len(agreement(rows)["reviewer_pairs"]) == 1


def test_csv_header_and_quoted_multilingual_text(tmp_path):
    p = tmp_path/"input.csv"
    rows = fixture_rows()
    rows[0]["value"] = 'A "quoted",\n multi-line message'
    save(p, MESSAGE_FIELDS, rows)
    assert read_csv(p, MESSAGE_FIELDS) == rows
    p.write_text("value,value\na,b\n")
    with pytest.raises(ValueError, match="header"):
        read_csv(p, MESSAGE_FIELDS)


def save(path, fields, rows):
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def reviewed_step():
    return dict(step_id="step1", incident="upi_dispute", kind="procedure", status="reviewed",
                official_source_url="https://www.npci.org.in/what-we-do/upi/faqs", section="Fixture section",
                source_date="2026-12-01", checked_on="2026-12-26", reviewer="demo-reviewer",
                step_text="Synthetic reviewer text", review_note="")


def test_only_current_reviewed_policy_is_published(monkeypatch, tmp_path):
    path = tmp_path/"register.csv"
    row = reviewed_step()
    pending = {**dict.fromkeys(RECOVERY_FIELDS, ""), "step_id":"step2", "incident":"upi_dispute",
               "kind":"compensation", "status":"pending", "review_note":"Official wording required"}
    save(path, RECOVERY_FIELDS, [pending, row])
    monkeypatch.setenv("FC_RECOVERY_REGISTER", str(path))
    active = recovery("upi_dispute", TODAY)
    assert active["steps"][0]["text"] == row["step_text"]
    assert active["steps"][0]["reviewer"] == row["reviewer"]
    assert active["pending_count"] == 1 and active["stale_count"] == 0
    old = recovery("upi_dispute", date(2027, 5, 1))
    assert old["steps"] == [] and old["stale_count"] == 1
    assert recovery("upi_dispute", date(2026, 12, 25))["steps"] == []
    save(path, RECOVERY_FIELDS, [dict(row, official_source_url="https://npci.org.in.example.org/")])
    assert recovery("upi_dispute", TODAY)["review"] == "invalid source register"
    assert recovery("upi_dispute", TODAY)["steps"] == []


@pytest.mark.parametrize(("key", "value"), [
    ("checked_on", "2026-01-01"), ("reviewer", ""), ("official_source_url", "http://www.rbi.org.in/"),
    ("official_source_url", "https://www.rbi.org.in@other.invalid/"),
    ("official_source_url", "https://www.rbi.org.in:443/\\@other.invalid"),
    ("status", "pending"), ("source_date", "invalid"), ("step_text", ""),
])
def test_unverified_policy_data_fails(key, value):
    with pytest.raises(ValueError):
        recovery_register([dict(reviewed_step(), **{key: value})])

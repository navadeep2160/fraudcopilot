import json

from fraudcopilot.train import lifecycle


def test_group_gate_rejects_weaker_and_accepts_separated_improvement():
    labels = [0, 1, 0, 1]
    groups = ["a", "b", "c", "d"]
    good = [(0.1, "cleared"), (0.9, "flagged")] * 2
    weak = [(0.4, "cleared"), (0.6, "flagged")] * 2
    assert lifecycle.compare(labels, groups, good, weak)["promote"] is False
    assert lifecycle.compare(labels, groups, weak, good)["promote"] is True


def test_rollback_switches_only_to_bound_previous_version(tmp_path, monkeypatch):
    class Model:
        versions = {"model_sha256": "a" * 64}

    monkeypatch.setattr(lifecycle, "FieldScorer", lambda _: Model())
    previous = tmp_path / "previous"
    candidate = tmp_path / "candidate"
    previous.mkdir()
    candidate.mkdir()
    (candidate / "decision.json").write_text(
        json.dumps({"previous": str(previous), "previous_sha256": "a" * 64})
    )
    lifecycle.switch(tmp_path, candidate)
    lifecycle.rollback(tmp_path)
    assert (tmp_path / "current").resolve() == previous

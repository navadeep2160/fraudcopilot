import numpy as np
import pytest
from fraudcopilot.train.comparison import classify, divide, candidates


def test_refuse_incompatible_artifact_before_inference():
    with pytest.raises(ValueError, match="specification"):
        classify({}, np.zeros((1, 1)))


def test_chronological_model_selection_requires_independent_groups():
    records = [
        {
            "package": "shared",
            "campaign": "",
            "collection_date": f"2020-01-0{i}T01:00:00Z",
            "first_seen_date": f"2020-01-0{i}T00:00:00Z",
            "sha256": str(i),
        }
        for i in (1, 2)
    ]
    with pytest.raises(ValueError, match="group"):
        divide(records, 0.5)
    assert len(candidates(17)) == 5

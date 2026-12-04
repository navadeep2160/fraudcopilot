import os, joblib, numpy as np, pytest
from pathlib import Path
from sklearn.ensemble import RandomForestClassifier
from fraudcopilot.evidence import EvidenceStore
from fraudcopilot.fusion import fuse
from fraudcopilot.apk.drebin_features import raw_tokens
from fraudcopilot.apk.ml_score import MLScorer, ML_CAP
from fraudcopilot.train.baseline_lamda import Platt

APK = Path(os.environ.get("FC_TEST_APK", "data/raw/benign/fdroid.apk"))


@pytest.mark.skipif(not APK.exists(), reason="needs a benign APK")
def test_ml_is_capped_and_self_contained(tmp_path):
    toks = raw_tokens(str(APK))
    vocab = {f"{g}_{t}": f"feat_{i}" for i, (g, t) in enumerate((g, t) for g, s in toks.items() for t in sorted(s)[:30])}
    cols = list(vocab.values()); rng = np.random.default_rng(0)
    X = rng.integers(0, 2, (300, len(cols))).astype(np.int8); y = (X[:, 0] | X[:, 1]).astype(int)
    rf = RandomForestClassifier(20, random_state=0).fit(X, y)
    cal = Platt().fit(rf.predict_proba(X)[:, 1], y)
    pkl = tmp_path / "m.pkl"
    joblib.dump({"models": {"GB": (rf, cal, 0.01)}, "fcols": cols, "vocab": vocab, "trained_on": "test"}, pkl)
    s = EvidenceStore(); MLScorer(str(pkl), model="GB").score(str(APK), s)
    ml = [e for e in s.all() if e.source == "ml"]
    assert ml and all(e.points * e.confidence <= ML_CAP for e in ml)
    assert fuse(s).band != "Low-indicators" or not any(e.supports == "ml_flag" for e in s.all())

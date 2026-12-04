"""Train the model we actually ship. Self-contained pickle: model + calibrator + threshold + feature list + vocabulary.
Recipe mirrors sliding_lamda.py (recent years only, 15% calibration slice, Platt, threshold = 1% FPR on a 10%-malware set).
Pick --train-years from the sliding-window results. Optional --test-year gives ONE honest next-year check."""
from __future__ import annotations
import argparse
from pathlib import Path
import joblib, numpy as np, pandas as pd
from sklearn.metrics import average_precision_score, f1_score
from .baseline_lamda import Platt, feature_columns, load, make_models, resample, tpr_at_fpr


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default="data/raw/lamda/LAMDA"); ap.add_argument("--version", default="var_thresh_0.01")
    ap.add_argument("--train-years", type=int, nargs="+", default=[2021, 2022, 2023])
    ap.add_argument("--test-year", type=int, default=None); ap.add_argument("--model", default="GB", choices=["LR", "RF", "GB"])
    ap.add_argument("--exclude-groups", nargs="*", default=["UsedPermissionsList"])
    ap.add_argument("--per-year", type=int, default=40000); ap.add_argument("--max-train", type=int, default=100000)
    ap.add_argument("--ratio", type=float, default=0.10); ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--out", default="models/deploy_gb.pkl")
    a = ap.parse_args(argv)
    root, rng = Path(a.root), np.random.default_rng(a.seed)
    keep = feature_columns(root, a.version, a.train_years[0], a.exclude_groups)
    parts = []
    for y in a.train_years:
        X, yy = load(root, a.version, y, None, keep)
        if len(yy) > a.per_year:
            s = rng.choice(len(yy), a.per_year, replace=False); X, yy = X[s], yy[s]
        parts.append((X, yy))
    X, y = np.vstack([p[0] for p in parts]), np.concatenate([p[1] for p in parts])
    if len(y) > a.max_train:
        s = rng.choice(len(y), a.max_train, replace=False); X, y = X[s], y[s]
    perm = rng.permutation(len(y)); nc = int(0.15 * len(y)); ci, fi = perm[:nc], perm[nc:]
    print(f"features: {len(keep)} | train rows {len(fi)} ({y[fi].mean():.0%} malware) | calibration rows {nc}")
    model = make_models(False, a.seed)[a.model]; model.fit(X[fi], y[fi])
    k = resample(y[ci], a.ratio, rng); Xc, yc = X[ci][k], y[ci][k]
    pc = model.predict_proba(Xc)[:, 1]; cal = Platt().fit(pc, yc)
    thr = float(np.quantile(cal.predict(pc)[yc == 0], 0.99))
    print(f"{a.model} fitted | calibrator=platt | threshold={thr:.3f} (1% FPR on a {a.ratio:.0%}-malware calibration set)")

    if a.test_year:
        Xt, yt = load(root, a.version, a.test_year, None, keep)
        if yt.sum() >= 100:
            j = resample(yt, a.ratio, rng); Xt, yt = Xt[j], yt[j]
            raw = model.predict_proba(Xt)[:, 1]; pred = (cal.predict(raw) > thr).astype(int)
            print(f"NEXT-YEAR CHECK {a.test_year} ({int(yt.sum())} malware / {int((1-yt).sum())} benign): TPR={pred[yt==1].mean():.3f} "
                  f"FPR={pred[yt==0].mean():.4f} F1={f1_score(yt, pred):.3f} PR-AUC={average_precision_score(yt, raw):.3f} TPR@1%FPR={tpr_at_fpr(yt, raw):.3f}")
        else:
            print(f"test year {a.test_year}: only {int(yt.sum())} malware, skipped")

    mp = pd.read_csv(root / a.version / "feature_mapping.csv")
    vocab = {n: c for n, c in zip(mp.feature_name, mp.mapped_name) if c in set(keep)}
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"models": {a.model: (model, cal, thr)}, "fcols": keep, "vocab": vocab,
                 "trained_on": f"{a.train_years[0]}-{a.train_years[-1]} ({a.model})", "args": vars(a)}, a.out)
    print(f"saved {a.out} (self-contained: no LAMDA files needed at scoring time)")


if __name__ == "__main__":
    from fraudcopilot.train.make_deploy import main as _main
    _main()

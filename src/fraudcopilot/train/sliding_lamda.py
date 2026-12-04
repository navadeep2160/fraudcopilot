"""Does retraining fix drift?  static (2013-14) vs sliding (last W years) vs cumulative (all earlier years), multi-seed.
Every test year is re-sampled to 10% malware (same test sets for every seed/policy). Threshold = 1% FPR on a calibration slice of the
training period, fixed for that test year. AUT = mean F1 over the test years (equally spaced)."""
from __future__ import annotations
import argparse, time
from pathlib import Path
import numpy as np, pandas as pd
from sklearn.metrics import average_precision_score, f1_score
from .baseline_lamda import Platt, aut, feature_columns, load, make_models, resample, tpr_at_fpr


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default="data/raw/lamda/LAMDA"); ap.add_argument("--version", default="var_thresh_0.01")
    ap.add_argument("--models", nargs="+", default=["RF", "GB"]); ap.add_argument("--seeds", type=int, default=3)
    ap.add_argument("--window", type=int, default=2, help="years for the sliding policy")
    ap.add_argument("--static-end", type=int, default=2014); ap.add_argument("--first-test", type=int, default=2016)
    ap.add_argument("--per-year", type=int, default=40000, help="max training rows kept per past year")
    ap.add_argument("--max-train", type=int, default=100000); ap.add_argument("--ratio", type=float, default=0.10)
    ap.add_argument("--min-malware", type=int, default=200); ap.add_argument("--exclude-groups", nargs="*", default=[])
    ap.add_argument("--out", default="reports/sliding_results.csv")
    a = ap.parse_args(argv)
    root = Path(a.root)
    years = sorted(int(p.name) for p in (root / a.version).iterdir() if p.is_dir() and p.name.isdigit())
    keep = feature_columns(root, a.version, years[0], a.exclude_groups)
    print(f"features: {len(keep)} | years: {years}")

    rng0 = np.random.default_rng(1234)            # fixed: identical test sets across seeds and policies
    train_ds, test_ds = {}, {}
    for y in years:
        X, yy = load(root, a.version, y, None, keep)
        n_mal = int(yy.sum())
        if y >= a.first_test and n_mal >= a.min_malware:
            j = resample(yy, a.ratio, rng0); test_ds[y] = (X[j], yy[j])
        elif y >= a.first_test:
            print(f"skip test year {y}: only {n_mal} malware")
        if len(yy) > a.per_year:
            s = rng0.choice(len(yy), a.per_year, replace=False); X, yy = X[s], yy[s]
        train_ds[y] = (X, yy)

    def train_years(policy, Y):
        prior = [y for y in years if y < Y]
        return {"static": [y for y in prior if y <= a.static_end], "sliding": prior[-a.window:], "cumulative": prior}[policy]

    rows = []
    for seed in range(a.seeds):
        rng = np.random.default_rng(seed)
        for policy in ("static", "sliding", "cumulative"):
            for mname in a.models:
                t0 = time.time()
                for Y, (Xt, yt) in test_ds.items():
                    ys = train_years(policy, Y)
                    X = np.vstack([train_ds[y][0] for y in ys]); y_ = np.concatenate([train_ds[y][1] for y in ys])
                    if len(y_) > a.max_train:
                        s = rng.choice(len(y_), a.max_train, replace=False); X, y_ = X[s], y_[s]
                    perm = rng.permutation(len(y_)); nc = int(0.15 * len(y_)); ci, fi = perm[:nc], perm[nc:]
                    model = make_models(True, seed)[mname]; model.fit(X[fi], y_[fi])
                    k = resample(y_[ci], a.ratio, rng); Xc, yc = X[ci][k], y_[ci][k]
                    pc = model.predict_proba(Xc)[:, 1]; cal = Platt().fit(pc, yc)
                    thr = float(np.quantile(cal.predict(pc)[yc == 0], 0.99))
                    raw = model.predict_proba(Xt)[:, 1]; pred = (cal.predict(raw) > thr).astype(int)
                    rows.append(dict(seed=seed, policy=policy, model=mname, year=Y, train_years=f"{ys[0]}-{ys[-1]}", n_train=len(y_),
                                     f1=f1_score(yt, pred, zero_division=0), tpr=float(pred[yt == 1].mean()), fpr=float(pred[yt == 0].mean()),
                                     pr_auc=average_precision_score(yt, raw), tpr_at_1fpr=tpr_at_fpr(yt, raw)))
                print(f"seed {seed} | {policy:10s} | {mname} | {time.time()-t0:.0f}s", flush=True)
    res = pd.DataFrame(rows); Path(a.out).parent.mkdir(parents=True, exist_ok=True); res.to_csv(a.out, index=False)

    for metric, title in (("f1", "F1 at fixed threshold (mean over seeds)"), ("tpr", "TPR / detection rate (mean)"), ("fpr", "FPR / false alarms (mean, target 0.01)")):
        print(f"\n=== {title} ===")
        t = res.groupby(["model", "policy", "year"])[metric].mean().unstack("year").round(3)
        print(t.to_string())
    print("\n=== AUT of F1 across test years: mean ± std over seeds ===")
    for (m, p), g in res.groupby(["model", "policy"]):
        v = [aut(gs.sort_values("year").f1.to_numpy()) for _, gs in g.groupby("seed")]
        print(f"{m:3s} {p:10s} AUT_F1 = {np.mean(v):.3f} ± {np.std(v):.3f}   (n_seeds={len(v)})")
    print(f"\nsaved {a.out}")


if __name__ == "__main__":
    from fraudcopilot.train.sliding_lamda import main as _main
    _main()

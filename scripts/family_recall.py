"""Which malware families does the model miss in a drift year?  Needs a pkl made by baseline_lamda.py.
Usage: python scripts/family_recall.py --pkl models/lamda_baseline_results.pkl --model RF --years 2017 2018 2019"""
import argparse, sys
from pathlib import Path
import joblib, numpy as np, pandas as pd
sys.path.insert(0, "src")
from fraudcopilot.train.baseline_lamda import load

ap = argparse.ArgumentParser()
ap.add_argument("--root", default="data/raw/lamda/LAMDA"); ap.add_argument("--version", default="var_thresh_0.01")
ap.add_argument("--pkl", default="models/lamda_baseline_results.pkl"); ap.add_argument("--model", default="RF")
ap.add_argument("--train-years", type=int, nargs="+", default=[2013, 2014])
ap.add_argument("--years", type=int, nargs="+", default=[2016, 2017, 2018, 2019, 2020])
ap.add_argument("--min-n", type=int, default=150)
ap.add_argument("--min-seen", type=int, default=50, help="a family counts as seen only with this many training malware samples")
a = ap.parse_args()
root = Path(a.root); blob = joblib.load(a.pkl); m, cal, thr = blob["models"][a.model]; keep = blob["fcols"]
cnt = pd.Series(dtype=float)
for y in a.train_years:
    _, yy, fam = load(root, a.version, y, None, keep, extra=True)
    cnt = cnt.add(pd.Series(fam[yy == 1]).value_counts(), fill_value=0)
seen = set(cnt[cnt >= a.min_seen].index)
print(f"model={a.model} threshold={thr:.3f}  (recall = share of that family's malware flagged)\n")
for y in a.years:
    X, yy, fam = load(root, a.version, y, None, keep, extra=True)
    mal = yy == 1
    flag = cal.predict(m.predict_proba(X)[:, 1]) > thr
    df = pd.DataFrame({"family": fam[mal], "hit": flag[mal]})
    df["seen_in_training"] = df.family.isin(seen)
    print(f"--- {y}: overall malware recall {df.hit.mean():.2f} | recall on families SEEN in training {df[df.seen_in_training].hit.mean():.2f} | on UNSEEN {df[~df.seen_in_training].hit.mean():.2f} ({(~df.seen_in_training).mean():.0%} of malware)")
    t = df.groupby("family").agg(n=("hit", "size"), recall=("hit", "mean"), seen=("seen_in_training", "first")).query("n >= @a.min_n").sort_values("n", ascending=False).head(8)
    print(t.round(2).to_string(), "\n")

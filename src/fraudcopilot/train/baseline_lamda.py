"""Baseline malware detector on LAMDA with TESSERACT-style time-aware evaluation.
 - train on the earliest years only; test on every later year (no random split across time)
 - every test set is re-sampled to ~10% malware (realistic ratio; avoids spatial bias)
 - calibrate (Platt vs isotonic, pick lower ECE), fix ONE threshold at 1% FPR on the old data, then watch it decay
 - AUT = area under time of F1 across the test years
Labels are already VirusTotal-based in LAMDA (malware = 4+ detections)."""
from __future__ import annotations
import argparse, time
from pathlib import Path
import numpy as np, pandas as pd, pyarrow.parquet as pq
import joblib
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, brier_score_loss, f1_score, roc_curve


def logit(p):
    p = np.clip(p, 1e-6, 1 - 1e-6)
    return np.log(p / (1 - p))


class Platt:
    def fit(self, p, y):
        self.m = LogisticRegression(C=1e6).fit(logit(p).reshape(-1, 1), y); return self
    def predict(self, p):
        return self.m.predict_proba(logit(p).reshape(-1, 1))[:, 1]


class Iso:
    def fit(self, p, y):
        self.m = IsotonicRegression(out_of_bounds="clip", y_min=0, y_max=1).fit(p, y); return self
    def predict(self, p):
        return self.m.predict(p)


def ece(y, p, bins=10):
    idx = np.clip(np.digitize(p, np.linspace(0, 1, bins + 1)) - 1, 0, bins - 1)
    return float(sum((idx == b).mean() * abs(y[idx == b].mean() - p[idx == b].mean()) for b in range(bins) if (idx == b).any()))


def aut(values):
    v = np.asarray(values, float)
    return float(((v[:-1] + v[1:]) / 2).mean()) if len(v) > 1 else float(v[0])


def tpr_at_fpr(y, p, target=0.01):
    fpr, tpr, _ = roc_curve(y, p)
    return float(tpr[max(np.searchsorted(fpr, target, side="right") - 1, 0)])


def resample(y, ratio, rng):
    """Return indices giving ~`ratio` malware, using as much data as possible."""
    pos, neg = np.flatnonzero(y == 1), np.flatnonzero(y == 0)
    max_pos = int(len(neg) * ratio / (1 - ratio))
    if len(pos) > max_pos:
        pos = rng.choice(pos, max_pos, replace=False)
    else:
        neg = rng.choice(neg, int(len(pos) * (1 - ratio) / ratio), replace=False)
    idx = np.concatenate([pos, neg]); rng.shuffle(idx); return idx


def feature_columns(root: Path, version: str, first_year: int, exclude_groups=()):
    """All feat_* columns, minus any feature group (e.g. URLDomainList) listed in exclude_groups."""
    f = sorted((root / version / str(first_year)).glob("*.parquet"))[0]
    cols = [c for c in pq.ParquetFile(f).schema.names if c.startswith("feat_")]
    if exclude_groups:
        mp = pd.read_csv(root / version / "feature_mapping.csv")
        mp["group"] = mp["feature_name"].str.split("_").str[0]
        drop = set(mp.loc[mp.group.isin(exclude_groups), "mapped_name"])
        cols = [c for c in cols if c not in drop]
    return cols


def load(root: Path, version: str, year: int, split: str | None = None, keep=None, extra=False):
    d = root / version / str(year)
    files = sorted(f for f in d.glob("*.parquet") if split is None or split in f.name.lower())
    df = pd.concat([pd.read_parquet(f) for f in files], ignore_index=True)
    fcols = keep or [c for c in df.columns if c.startswith("feat_")]
    X, y = df[fcols].to_numpy(dtype=np.int8), df["label"].to_numpy(dtype=int)
    return (X, y, df["family"].to_numpy()) if extra else (X, y)


def make_models(quick: bool, seed: int):
    return {
        "LR": LogisticRegression(max_iter=300, C=1.0),
        "RF": RandomForestClassifier(n_estimators=100 if quick else 300, n_jobs=-1, random_state=seed, min_samples_leaf=2),
        "GB": HistGradientBoostingClassifier(max_iter=150 if quick else 400, learning_rate=0.1, random_state=seed),
    }


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default="data/raw/lamda/LAMDA")
    ap.add_argument("--version", default="var_thresh_0.01")
    ap.add_argument("--train-years", type=int, nargs="+", default=[2013, 2014])
    ap.add_argument("--models", nargs="+", default=["LR", "RF", "GB"])
    ap.add_argument("--ratio", type=float, default=0.10)
    ap.add_argument("--min-malware", type=int, default=200)
    ap.add_argument("--exclude-groups", nargs="*", default=[], help="feature groups to drop, e.g. URLDomainList ActivityList")
    ap.add_argument("--quick", action="store_true", help="subsample training data; fast sanity run")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--out", default="reports/lamda_baseline_results.csv")
    a = ap.parse_args(argv)
    rng = np.random.default_rng(a.seed)
    root = Path(a.root)

    # --- data
    keep = feature_columns(root, a.version, a.train_years[0], a.exclude_groups)
    print(f"features used: {len(keep)}" + (f" (dropped groups: {a.exclude_groups})" if a.exclude_groups else ""))
    parts = [load(root, a.version, y, "train", keep) for y in a.train_years]
    Xtr, ytr = np.vstack([p[0] for p in parts]), np.concatenate([p[1] for p in parts])
    if a.quick and len(ytr) > 40000:
        s = rng.choice(len(ytr), 40000, replace=False); Xtr, ytr = Xtr[s], ytr[s]
    hold = [load(root, a.version, y, "test", keep) for y in a.train_years]      # same period, unseen rows
    Xh, yh = np.vstack([p[0] for p in hold]), np.concatenate([p[1] for p in hold])
    i = resample(yh, a.ratio, rng); Xh, yh = Xh[i], yh[i]
    half = len(yh) // 2; perm = rng.permutation(len(yh))
    cal_i, iid_i = perm[:half], perm[half:]
    print(f"train: {len(ytr)} rows ({ytr.mean():.0%} malware) | holdout(10%): {len(yh)} rows -> calib {len(cal_i)}, iid-test {len(iid_i)}")

    tests = {"IID(" + "-".join(map(str, a.train_years)) + ")": (Xh[iid_i], yh[iid_i])}
    years = sorted(int(p.name) for p in (root / a.version).iterdir() if p.is_dir() and p.name.isdigit())
    for y in (y for y in years if y > max(a.train_years)):
        X, yy = load(root, a.version, y, None, keep)
        if yy.sum() < a.min_malware:
            print(f"skip {y}: only {int(yy.sum())} malware (< {a.min_malware})"); continue
        j = resample(yy, a.ratio, rng); tests[str(y)] = (X[j], yy[j])

    # --- models
    rows, cals = [], {}
    all_models = make_models(a.quick, a.seed)
    for name in a.models:
        m = all_models[name]; t = time.time(); m.fit(Xtr, ytr)
        pc = m.predict_proba(Xh[cal_i])[:, 1]; yc = yh[cal_i]
        pi = m.predict_proba(Xh[iid_i])[:, 1]; yi = yh[iid_i]
        cands = {"platt": Platt().fit(pc, yc), "isotonic": Iso().fit(pc, yc)}
        best = min(cands, key=lambda k: ece(yi, cands[k].predict(pi)))
        cal = cands[best]
        thr = float(np.quantile(cal.predict(pc)[yc == 0], 0.99))          # 1% FPR on OLD data, then fixed
        print(f"{name}: fit {time.time()-t:.0f}s | calibrator={best} | threshold={thr:.3f}")
        cals[name] = (m, cal, thr)
        for label, (X, y) in tests.items():
            raw = m.predict_proba(X)[:, 1]; p = cal.predict(raw); pred = (p > thr).astype(int)
            rows.append(dict(model=name, test=label, n_mal=int(y.sum()), n_ben=int((1 - y).sum()),
                             pr_auc=average_precision_score(y, raw), tpr_at_1fpr=tpr_at_fpr(y, raw),
                             tpr_fixed=float(pred[y == 1].mean()), fpr_fixed=float(pred[y == 0].mean()),
                             f1_fixed=f1_score(y, pred, zero_division=0), ece=ece(y, p), brier=brier_score_loss(y, p)))
    res = pd.DataFrame(rows)
    Path(a.out).parent.mkdir(parents=True, exist_ok=True); res.to_csv(a.out, index=False)
    Path("models").mkdir(exist_ok=True); pkl = f"models/{Path(a.out).stem}.pkl"
    joblib.dump({"models": cals, "fcols": keep, "args": vars(a)}, pkl)

    later = [t for t in tests if not t.startswith("IID")]
    print("\n=== F1 at the fixed 1%-FPR threshold (rows: test year) ===")
    print(res.pivot(index="test", columns="model", values="f1_fixed").reindex(list(tests)).round(3).to_string())
    print("\n=== TPR at the fixed threshold ===")
    print(res.pivot(index="test", columns="model", values="tpr_fixed").reindex(list(tests)).round(3).to_string())
    print("\n=== FPR at the fixed threshold (target 0.01) ===")
    print(res.pivot(index="test", columns="model", values="fpr_fixed").reindex(list(tests)).round(3).to_string())
    print("\n=== AUT (F1, years after training) ===")
    for name in a.models:
        f = [res[(res.model == name) & (res.test == t)].f1_fixed.iloc[0] for t in later]
        print(f"{name}: AUT_F1 = {aut(f):.3f}" if f else f"{name}: no later years")
    print(f"\nsaved {a.out} and {pkl}")


if __name__ == "__main__":
    # re-import so pickled classes live in the package module, not __main__ (lets other scripts reload the model)
    from fraudcopilot.train.baseline_lamda import main as _main
    _main()

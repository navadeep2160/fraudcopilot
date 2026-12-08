"""Turn the experiment CSVs into review-ready figures (PNG, 200 dpi).
Inputs : reports/sliding_full.csv (static vs sliding vs cumulative, seeds)  and  reports/lamda_all.csv (baseline, IID vs future years)
Outputs: reports/figures/*.png      Usage: python scripts/make_figures.py"""
import sys
from pathlib import Path
import numpy as np, pandas as pd
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt

out = Path("reports/figures"); out.mkdir(parents=True, exist_ok=True)
COL = {"static": "#c0392b", "sliding": "#1f77b4", "cumulative": "#7f8c8d"}
NICE = {"static": "Static (train 2013-14 once)", "sliding": "Sliding (last 2 years)", "cumulative": "Cumulative (all earlier years)"}


def aut(v):
    v = np.asarray(v, float); return float(((v[:-1] + v[1:]) / 2).mean()) if len(v) > 1 else float(v[0])


def fig_drift(sl, model):
    d = sl[sl.model == model]
    fig, ax = plt.subplots(figsize=(8, 4.5))
    for pol in ("static", "sliding", "cumulative"):
        g = d[d.policy == pol].groupby("year").f1.agg(["mean", "min", "max"])
        ax.plot(g.index, g["mean"], marker="o", color=COL[pol], label=NICE[pol], lw=2)
        ax.fill_between(g.index, g["min"], g["max"], color=COL[pol], alpha=0.15)
    ax.set_xlabel("Test year"); ax.set_ylabel("F1 at fixed 1%-FPR threshold"); ax.set_ylim(0, 1)
    ax.set_title(f"Malware detection decays on future apps unless retrained ({model}, 10% malware test sets)")
    ax.grid(alpha=0.3); ax.legend(loc="lower left"); fig.tight_layout(); fig.savefig(out / f"fig1_drift_f1_{model}.png", dpi=200); plt.close(fig)


def fig_aut(sl):
    rows = []
    for (m, p), g in sl.groupby(["model", "policy"]):
        v = [aut(gs.sort_values("year").f1) for _, gs in g.groupby("seed")]
        rows.append((m, p, np.mean(v), np.std(v)))
    df = pd.DataFrame(rows, columns=["model", "policy", "mean", "std"])
    fig, ax = plt.subplots(figsize=(7, 4.2)); models = sorted(df.model.unique()); w = 0.25
    for i, pol in enumerate(("static", "sliding", "cumulative")):
        d = df[df.policy == pol].set_index("model").reindex(models)
        ax.bar(np.arange(len(models)) + (i - 1) * w, d["mean"], w, yerr=d["std"], color=COL[pol], label=NICE[pol], capsize=3)
        for x, v in zip(np.arange(len(models)) + (i - 1) * w, d["mean"]): ax.text(x, v + 0.015, f"{v:.2f}", ha="center", fontsize=8)
    ax.set_xticks(np.arange(len(models))); ax.set_xticklabels(models); ax.set_ylabel("AUT (time-averaged F1)"); ax.set_ylim(0, 1)
    ax.set_title("Time-aware score (AUT): retraining policy matters more than model choice"); ax.legend(fontsize=8); ax.grid(axis="y", alpha=0.3)
    fig.tight_layout(); fig.savefig(out / "fig2_aut_by_policy.png", dpi=200); plt.close(fig)


def fig_tradeoff(sl, model):
    d = sl[sl.model == model]
    fig, axs = plt.subplots(1, 2, figsize=(11, 4.2))
    for pol in ("static", "sliding", "cumulative"):
        g = d[d.policy == pol].groupby("year")[["tpr", "fpr"]].mean()
        axs[0].plot(g.index, g.tpr, marker="o", color=COL[pol], label=NICE[pol]); axs[1].plot(g.index, g.fpr * 100, marker="o", color=COL[pol], label=NICE[pol])
    axs[0].set_title("Detection rate (share of malware flagged)"); axs[0].set_ylim(0, 1)
    axs[1].axhline(1.0, color="k", ls="--", lw=1); axs[1].text(d.year.min(), 1.05, "1% target", fontsize=8)
    axs[1].set_title("False-alarm rate on benign apps (%)")
    for a in axs: a.set_xlabel("Test year"); a.grid(alpha=0.3)
    axs[0].legend(fontsize=8); fig.suptitle(f"Detection vs false alarms ({model})"); fig.tight_layout(); fig.savefig(out / f"fig3_detection_vs_false_alarms_{model}.png", dpi=200); plt.close(fig)


def fig_iid(base):
    d = base.copy(); d["is_iid"] = d.test.str.startswith("IID")
    fig, ax = plt.subplots(figsize=(8, 4.2))
    for m, g in d.groupby("model"):
        g = g.copy(); g["x"] = g.test.apply(lambda t: 2012.5 if t.startswith("IID") else int(t)); g = g.sort_values("x")
        ax.plot(g.x, g.f1_fixed, marker="o", label=m)
    ax.set_xticks([2012.5] + sorted(int(t) for t in d.test if not t.startswith("IID"))); ax.set_xticklabels(["random\nsplit"] + [str(t) for t in sorted(int(t) for t in d.test if not t.startswith("IID"))])
    ax.set_ylabel("F1"); ax.set_ylim(0, 1); ax.set_title("A 0.90-F1 model on a random split collapses on later years (trained on 2013-14)")
    ax.grid(alpha=0.3); ax.legend(); fig.tight_layout(); fig.savefig(out / "fig4_random_split_vs_future.png", dpi=200); plt.close(fig)


if Path("reports/sliding_full.csv").exists():
    sl = pd.read_csv("reports/sliding_full.csv")
    for m in sorted(sl.model.unique()): fig_drift(sl, m); fig_tradeoff(sl, m)
    fig_aut(sl)
else:
    print("missing reports/sliding_full.csv", file=sys.stderr)
for cand in ("reports/lamda_all.csv", "reports/lamda_baseline_results.csv"):
    if Path(cand).exists(): fig_iid(pd.read_csv(cand)); break
print("figures:", *sorted(p.name for p in out.glob("*.png")), sep="\n  ")

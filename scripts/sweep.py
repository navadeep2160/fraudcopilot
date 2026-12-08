"""Run the full pipeline over a folder of benign APKs; print summary + WHY each non-clean app is not clean.
Usage: python scripts/sweep.py [--dir data/raw/benign] [--model-pkl models/deploy_gb.pkl --model GB]"""
import argparse, glob, os, sys, tempfile, collections
sys.path.insert(0, "src")
from fraudcopilot.pipeline import analyse_apk

ap = argparse.ArgumentParser()
ap.add_argument("--dir", default="data/raw/benign"); ap.add_argument("--model-pkl"); ap.add_argument("--model", default="GB")
ap.add_argument("--lamda-root", default="data/raw/lamda/LAMDA"); ap.add_argument("--out", default="reports/sweep.csv")
a = ap.parse_args()
scorer = None
if a.model_pkl:
    from fraudcopilot.apk.ml_score import MLScorer
    scorer = MLScorer(a.model_pkl, a.lamda_root, model=a.model)
q = tempfile.mkdtemp()
rows = []
for f in sorted(glob.glob(os.path.join(a.dir, "*.apk"))):
    r = analyse_apk(f, quarantine=q, scorer=scorer)
    rows.append((os.path.basename(f), r))
bands = collections.Counter(r["risk"]["band"] for _, r in rows)
n = len(rows)
print(f"== SUMMARY ({n} apps) ==")
print(" | ".join(f"{b} {bands[b]}" for b in ("Low-indicators", "Needs Verification", "Medium", "High")))
alarm = bands["Medium"] + bands["High"]
print(f"alarm rate (Medium+High): {alarm}/{n} = {alarm/max(n,1):.1%} | not-clean rate (anything but Low): {n-bands['Low-indicators']}/{n} = {(n-bands['Low-indicators'])/max(n,1):.1%}")
print("\n== WHY each non-clean app is not clean ==")
for name, r in rows:
    if r["risk"]["band"] == "Low-indicators":
        continue
    print(f"\n{name[:46]:46s} {r['risk']['band']} (score {r['risk']['score']})")
    for e in r["evidence"]:
        if e["points"] > 0 or e["type"] == "failure":
            print(f"   {e['points']:5.1f}  {e['type']:11s} {e['source']:6s} {e['value'][:105]}")
    for u in r["risk"]["uncertainty"]:
        print(f"   note: {u[:110]}")
os.makedirs(os.path.dirname(a.out), exist_ok=True)
with open(a.out, "w") as fh:
    fh.write("apk,band,score\n"); [fh.write(f"{nm},{r['risk']['band']},{r['risk']['score']}\n") for nm, r in rows]
print(f"\nsaved {a.out}")

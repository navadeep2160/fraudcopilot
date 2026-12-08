"""Run the full reverse-engineering investigation over a folder of APKs; one-line-per-app table + chains found.
Usage: python scripts/re_sweep.py --dir data/raw/benign [--model-pkl models/deploy_gb.pkl --model GB]   (~20-40 s per app)"""
import argparse, glob, os, sys, time
sys.path.insert(0, "src")
from fraudcopilot.re.investigate import investigate

ap = argparse.ArgumentParser()
ap.add_argument("--dir", default="data/raw/benign"); ap.add_argument("--out", default="reports/investigations")
ap.add_argument("--model-pkl"); ap.add_argument("--model", default="GB"); ap.add_argument("--lamda-root", default="data/raw/lamda/LAMDA")
ap.add_argument("--limit", type=int, default=0)
a = ap.parse_args()
scorer = None
if a.model_pkl:
    from fraudcopilot.apk.ml_score import MLScorer
    scorer = MLScorer(a.model_pkl, a.lamda_root, model=a.model)
files = sorted(glob.glob(os.path.join(a.dir, "*.apk")))[: a.limit or None]
print(f"{'apk':38s} {'band':19s} {'score':>5s} {'secs':>5s}  tools   chains")
rows = []
for f in files:
    t = time.time()
    try:
        r = investigate(f, out_root=a.out, scorer=scorer)
    except Exception as e:
        print(f"{os.path.basename(f)[:38]:38s} CRASH {type(e).__name__}: {e}"); continue
    chains = [e["value"].split(":")[0] for e in r["evidence"] if e["type"] == "rule_hit" and e["source"] == "static" and ":" in e["value"] and e["location"] != "manifest"]
    tl = "".join("J" if x["ok"] and x["tool"] == "jadx" else "A" if x["ok"] else "-" for x in r["tool_runs"])
    print(f"{os.path.basename(f)[:38]:38s} {r['risk']['band']:19s} {r['risk']['score']:5.1f} {time.time()-t:5.0f}  {tl:6s}  {','.join(chains)}", flush=True)
    rows.append((os.path.basename(f), r["risk"]["band"], r["risk"]["score"], chains))
n = len(rows)
print(f"\n{n} apps | Low {sum(b=='Low-indicators' for _,b,_,_ in rows)} | NeedsVerif {sum(b=='Needs Verification' for _,b,_,_ in rows)} | Medium {sum(b=='Medium' for _,b,_,_ in rows)} | High {sum(b=='High' for _,b,_,_ in rows)} | apps with a behaviour chain: {sum(bool(c) for *_,c in rows)}")
print("reports in", a.out)

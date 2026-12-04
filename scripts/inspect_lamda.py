"""Print what is inside LAMDA so we can check our assumptions.  Usage: python scripts/inspect_lamda.py [LAMDA_ROOT] [version]"""
import sys
from pathlib import Path
import pandas as pd, pyarrow.parquet as pq

root = Path(sys.argv[1] if len(sys.argv) > 1 else "data/raw/lamda/LAMDA")
ver = sys.argv[2] if len(sys.argv) > 2 else "var_thresh_0.01"
print("== README (first 40 lines) =="); print("\n".join((root / "README.md").read_text(errors="ignore").splitlines()[:40]))
print("\n== metadata.csv =="); m = pd.read_csv(root / "metadata.csv", nrows=5); print(m.to_string()); print("columns:", list(m.columns))
print("\n== feature_mapping.csv (first 5) =="); print(pd.read_csv(root / ver / "feature_mapping.csv", nrows=5).to_string())
print(f"\n== {ver}: files per year ==")
for y in sorted(p for p in (root / ver).iterdir() if p.is_dir()):
    print(y.name, sorted(f.name for f in y.iterdir()))
f = next(iter(sorted((root / ver / "2016").glob("*.parquet"))))
sch = pq.ParquetFile(f).schema
names = sch.names
non_feat = [n for n in names if not n.startswith("feat_")]
print(f"\n== {f.name}: {len(names)} columns, {len(names)-len(non_feat)} feat_*; non-feature columns: {non_feat}")
df = pd.read_parquet(f, columns=non_feat) if non_feat else pd.DataFrame()
print(df.head().to_string()); print("index name:", pq.read_table(f).to_pandas().index.name)
print("\n== rows / malware per year/split ==")
for y in sorted(p for p in (root / ver).iterdir() if p.is_dir()):
    for f in sorted(y.glob("*.parquet")):
        d = pd.read_parquet(f, columns=["label"])
        print(f"{f.name:22s} rows={len(d):7d} malware={int(d['label'].sum()):7d} ({d['label'].mean():.0%})")

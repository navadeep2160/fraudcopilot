"""Download a random, reproducible sample of benign open-source APKs from F-Droid (official repo, index-v2.json).
Each file is verified against the SHA-256 in the index. Usage: python scripts/fetch_fdroid.py --n 40 --max-mb 25
Note: F-Droid apps are open-source apps; they are NOT representative of Play Store / banking apps."""
import argparse, hashlib, json, random, sys, time, urllib.request
from pathlib import Path

BASE = "https://f-droid.org/repo"
UA = {"User-Agent": "FraudCopilot-student-research/0.1"}


def latest_version(pkg_entry):
    """Return (versionCode, filename, sha256, size) of the newest version, or None."""
    best = None
    for v in (pkg_entry.get("versions") or {}).values():
        f, m = v.get("file") or {}, v.get("manifest") or {}
        if not f.get("name") or "versionCode" not in m:
            continue
        cand = (int(m["versionCode"]), f["name"].lstrip("/"), f.get("sha256"), int(f.get("size") or 0))
        if cand[1].endswith(".apk") and (best is None or cand[0] > best[0]):
            best = cand
    return best


def pick_apps(index, n, max_mb, seed):
    items = []
    for pkg, entry in sorted(index["packages"].items()):
        lv = latest_version(entry)
        if lv and 0 < lv[3] <= max_mb * 1024 * 1024:
            items.append((pkg,) + lv)
    random.Random(seed).shuffle(items)
    return items[:n]


def get(url, timeout=120):
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout) as r:
        return r.read()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=40); ap.add_argument("--max-mb", type=float, default=25)
    ap.add_argument("--seed", type=int, default=42); ap.add_argument("--out", default="data/raw/benign")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
    print("downloading F-Droid index (tens of MB)...", flush=True)
    index = json.loads(get(f"{BASE}/index-v2.json", timeout=600))
    sel = pick_apps(index, a.n, a.max_mb, a.seed)
    print(f"selected {len(sel)} apps (seed {a.seed}, max {a.max_mb} MB)")
    verified = {}
    ok = 0
    for pkg, vc, fname, sha, size in sel:
        dest = out / f"fd_{pkg}.apk"
        if a.dry_run:
            print(f"  would fetch {pkg} v{vc} {size/1e6:.1f} MB"); continue
        if not sha:
            continue
        if dest.exists() and hashlib.sha256(dest.read_bytes()).hexdigest() == sha:
            verified[dest.name] = sha
            print(f"  have {dest.name}"); ok += 1; continue
        try:
            data = get(f"{BASE}/{fname}")
            if sha and hashlib.sha256(data).hexdigest() != sha:
                print(f"  HASH MISMATCH, skipped {pkg}"); continue
            dest.write_bytes(data); ok += 1
            verified[dest.name] = sha
            print(f"  ok {dest.name} ({len(data)/1e6:.1f} MB)", flush=True)
        except Exception as e:
            print(f"  failed {pkg}: {type(e).__name__}")
        time.sleep(0.5)
    if not a.dry_run:
        (out / "SHA256SUMS").write_text("".join(f"{v}  {k}\n" for k,v in sorted(verified.items())))
    print(f"done: {ok} APKs in {out}")


if __name__ == "__main__":
    main()

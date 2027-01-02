"""Bridge: real APK -> LAMDA/Drebin-style feature vector.
Token formats (from LAMDA feature_mapping.csv):
  ActivityList_<raw android:name>  ServiceList_  BroadcastReceiverList_   (raw manifest names, may be relative like '.MainActivity')
  IntentFilterList_<action or category>   HardwareComponentsList_<uses-feature>   RequestedPermissionList_<uses-permission>
  URLDomainList_<host>   RestrictedApiList_<pkg.Class.method>   SuspiciousApiList_<Lpkg/Class.method>
NOT reproduced: UsedPermissionsList (needs an API->permission map). Train deployable models with --exclude-groups UsedPermissionsList.
Only tokens found in the LAMDA vocabulary become features; everything else is ignored, and coverage is reported."""
from __future__ import annotations
import re, zipfile
from pathlib import Path
from urllib.parse import urlparse
import numpy as np, pandas as pd
from .dexrefs import parse_dex

try:
    from loguru import logger as _lg
    _lg.remove()
except Exception:
    pass
try:
    from androguard.core.apk import APK
except Exception:
    from androguard.core.bytecodes.apk import APK

ANS = "{http://schemas.android.com/apk/res/android}"
URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{3,300}")
DEPLOYABLE_EXCLUDE = ("UsedPermissionsList",)


def raw_tokens(apk_path: str) -> dict[str, set[str]]:
    """Extract candidate tokens per group, WITHOUT looking at any vocabulary."""
    apk = APK(apk_path)
    if not apk.is_valid_APK() or not apk.get_package():
        raise ValueError("manifest empty or invalid")
    man = apk.get_android_manifest_xml()
    g = {k: set() for k in ("ActivityList", "ServiceList", "BroadcastReceiverList", "IntentFilterList",
                            "HardwareComponentsList", "RequestedPermissionList", "URLDomainList",
                            "RestrictedApiList", "SuspiciousApiList")}
    nm = lambda e: e.get(ANS + "name")
    for tag, grp in (("activity", "ActivityList"), ("activity-alias", "ActivityList"), ("service", "ServiceList"), ("receiver", "BroadcastReceiverList")):
        for e in man.iter(tag):
            if nm(e):
                g[grp].add(nm(e))
    for e in man.iter("intent-filter"):
        for c in e:
            if c.tag in ("action", "category") and nm(c):
                g["IntentFilterList"].add(nm(c))
    for e in man.iter("uses-feature"):
        if nm(e):
            g["HardwareComponentsList"].add(nm(e))
    for tag in ("uses-permission", "uses-permission-sdk-23"):
        for e in man.iter(tag):
            if nm(e):
                g["RequestedPermissionList"].add(nm(e))
    with zipfile.ZipFile(apk_path) as z:
        for n in z.namelist():
            if n.endswith(".dex") and "/" not in n:
                try:
                    strings, refs = parse_dex(z.read(n))
                except (ValueError, IndexError, OSError) as exc:
                    raise ValueError(f"Unreadable DEX: {n}") from exc
                for s in strings:
                    if s.startswith(("http://", "https://")):
                        for u in URL_RE.findall(s):
                            h = urlparse(u).hostname
                            if h:
                                g["URLDomainList"].add(h.lower())
                for cls, meth in refs:
                    if cls.startswith("L") and cls.endswith(";"):
                        g["SuspiciousApiList"].add(f"{cls[:-1]}.{meth}")
                        g["RestrictedApiList"].add(f"{cls[1:-1].replace('/', '.')}.{meth}")
    return g


class Vocabulary:
    def __init__(self, src):
        """src: path to feature_mapping.csv, or a dict {feature_name: feat_i} (self-contained model files)."""
        if isinstance(src, dict):
            self.name_to_col = dict(src)
        else:
            m = pd.read_csv(src)
            self.name_to_col = dict(zip(m.feature_name, m.mapped_name))
        self.ordered = [(c, n.split("_")[0]) for n, c in self.name_to_col.items()]

    def deployable_cols(self, exclude=DEPLOYABLE_EXCLUDE):
        return [c for c, g in self.ordered if g not in exclude]

    def vectorize(self, tokens: dict[str, set[str]], fcols: list[str]):
        hit, report = set(), {}
        for grp, toks in tokens.items():
            matched = {f"{grp}_{t}" for t in toks if f"{grp}_{t}" in self.name_to_col}
            hit |= {self.name_to_col[n] for n in matched}
            report[grp] = (len(matched), len(toks))
        x = np.array([[1 if c in hit else 0 for c in fcols]], dtype=np.int8)
        return x, report, hit


def extract_vector(apk_path: str, vocab: Vocabulary, fcols: list[str]):
    return vocab.vectorize(raw_tokens(apk_path), fcols)


def main():
    import argparse, joblib
    ap = argparse.ArgumentParser(description="Show LAMDA-style features of an APK and (optionally) score it with a trained model")
    ap.add_argument("apk"); ap.add_argument("--root", default="data/raw/lamda/LAMDA"); ap.add_argument("--version", default="var_thresh_0.01")
    ap.add_argument("--pkl", help="model pickle from baseline_lamda (must have been trained with --exclude-groups UsedPermissionsList)")
    ap.add_argument("--model", default="RF"); ap.add_argument("--show", type=int, default=0, help="print N matched tokens per group")
    a = ap.parse_args()
    vocab = Vocabulary(Path(a.root) / a.version / "feature_mapping.csv")
    fcols = None
    if a.pkl:
        blob = joblib.load(a.pkl); fcols = blob["fcols"]
    if fcols is None:
        fcols = vocab.deployable_cols()
    toks = raw_tokens(a.apk)
    x, report, hit = vocab.vectorize(toks, fcols)
    print(f"APK: {a.apk}\nfeatures set to 1: {int(x.sum())} of {x.shape[1]}")
    print("group                    in_vocab / found_in_apk")
    for g_, (k, n) in report.items():
        print(f"  {g_:24s} {k:5d} / {n}")
    if a.show:
        inv = {v: k for k, v in vocab.name_to_col.items()}
        for g_ in report:
            names = sorted(inv[c] for c in hit if inv[c].startswith(g_ + "_"))[: a.show]
            print(f"\n[{g_}]"); [print("  ", n) for n in names]
    if a.pkl:
        m, cal, thr = blob["models"][a.model]
        p = float(cal.predict(m.predict_proba(x)[:, 1])[0])
        print(f"\n{a.model} calibrated malware score = {p:.3f} (threshold {thr:.3f}) -> {'ABOVE' if p > thr else 'below'} threshold")
        print("NOTE: a static 2013-14 model is stale for modern apps; use this only to check the bridge works.")


if __name__ == "__main__":
    main()

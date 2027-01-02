import argparse, json
from .pipeline import analyse_text, analyse_apk


def main():
    ap = argparse.ArgumentParser(prog="fraudcopilot")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("text", help="Stage 0: check a link / message before download")
    a.add_argument("text")
    b = sub.add_parser("apk", help="Analyse an APK file (run only inside the isolated VM)")
    b.add_argument("path")
    b.add_argument("--message", help="optional message/link that delivered the APK")
    b.add_argument("--model-pkl", help="trained model (adds a capped ML score as evidence)")
    b.add_argument("--model", default="GB"); b.add_argument("--lamda-root", default="data/raw/lamda/LAMDA")
    c = sub.add_parser("investigate", help="Full reverse-engineering investigation (JADX + Apktool + code-level rules); writes a package + report.md")
    c.add_argument("path"); c.add_argument("--out", default="reports/investigations"); c.add_argument("--model-pkl"); c.add_argument("--model", default="GB")
    c.add_argument("--lamda-root", default="data/raw/lamda/LAMDA"); c.add_argument("--no-jadx", action="store_true"); c.add_argument("--no-apktool", action="store_true")
    c.add_argument("--deep",action="store_true",help="Request deep inspection even for a resolved fast screen")
    c.add_argument("--trace", help="Import a separately collected hash-bound trace")
    c.add_argument("--keep-workspace", action="store_true")
    listing = sub.add_parser("listing", help="Compare an annotated permission denial with a saved APK report")
    for field in ("listing", "quote", "permission", "report"):
        listing.add_argument(field)
    citizen = sub.add_parser("citizen", help="Check a local citizen case")
    citizen.add_argument("kind",choices=("url","message","qr","upi","offer","recovery"))
    citizen.add_argument("value")
    citizen.add_argument("--language",choices=("en","hi","te","hinglish"))
    args = ap.parse_args()
    if args.cmd=="citizen":
        from .shield.citizen import assess,offer,recovery
        result=offer(args.value) if args.kind=="offer" else recovery(args.value) if args.kind=="recovery" else assess(args.kind,args.value,args.language)
        print(json.dumps(result,indent=2,ensure_ascii=False))
        return
    if args.cmd == "listing":
        from pathlib import Path
        from .shield.listing_claim import compare
        print(json.dumps(compare(args.listing, args.quote, args.permission, json.loads(Path(args.report).read_text())), indent=2))
        return
    if args.cmd == "investigate":
        from .re.investigate import investigate
        scorer = None
        if args.model_pkl:
            from .apk.ml_score import MLScorer
            scorer = MLScorer(args.model_pkl, args.lamda_root, model=args.model)
        res = investigate(args.path, out_root=args.out, scorer=scorer, use_jadx=not args.no_jadx, use_apktool=not args.no_apktool, keep_workspace=args.keep_workspace, trace_path=args.trace,force_deep=args.deep)
        print(f"{res['risk']['band']} (score {res['risk']['score']}) | tools: " + ", ".join(f"{t['tool']}={'ok' if t['ok'] else 'FAILED'} ({t['seconds']}s)" for t in res["tool_runs"]))
        print(f"package: {res['package_dir']}  ->  open report.md")
        return
    if args.cmd == "text":
        out = analyse_text(args.text)
    else:
        scorer = None
        if args.model_pkl:
            from .apk.ml_score import MLScorer
            scorer = MLScorer(args.model_pkl, args.lamda_root, model=args.model)
        out = analyse_apk(args.path, pre_text=args.message, scorer=scorer)
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()

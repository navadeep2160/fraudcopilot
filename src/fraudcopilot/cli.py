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
    args = ap.parse_args()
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

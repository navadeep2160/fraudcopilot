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
    args = ap.parse_args()
    out = analyse_text(args.text) if args.cmd == "text" else analyse_apk(args.path, pre_text=args.message)
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()

"""One entry point:  python scripts/fraudshield.py <apk | qr image | upi:// link | web address | message text | text file>  [--json]"""
import json, re, subprocess, sys
from pathlib import Path
from fraudcopilot.shield import qr, message, upi, urlcheck

IMAGES = {".png", ".jpg", ".jpeg", ".webp", ".bmp"}
DOMAIN = re.compile(r"^[a-z0-9-]+(\.[a-z0-9-]+)+(/\S*)?$", re.I)


def route(arg):
    p = Path(arg)
    if p.is_file():
        ext = p.suffix.lower()
        if ext == ".apk":
            return "apk", None
        if ext in IMAGES:
            return "qr_image", qr.analyse_image(arg)
        return "message", message.check(p.read_text(errors="ignore"))
    s = arg.strip()
    if s.lower().startswith("upi://"):
        return "upi", upi.explain(s)
    if " " not in s and (s.lower().startswith(("http://", "https://", "www.")) or DOMAIN.match(s)):
        return "url", urlcheck.check(s)
    return "message", message.check(arg)


def show_one(res, label):
    print(f"[{label}] {res['status']}")
    for k, v in (res.get("fields") or {}).items():
        print(f"    {k}: {v}")
    for f in res.get("findings", []):
        print(f"  - {f['severity']:9} {f['text']}")
    if res.get("notice"):
        print("  Note:", res["notice"])


def main():
    args = [a for a in sys.argv[1:] if a != "--json"]
    kind, res = route(args[0])
    if kind == "apk":
        sys.exit(subprocess.run([sys.executable, "-m", "fraudcopilot.cli", "investigate", args[0],
                                 "--model-pkl", "models/deploy_gb.pkl", "--model", "GB"]).returncode)
    if "--json" in sys.argv:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    elif kind == "qr_image":
        print(f"QR image: {res['status']}, {len(res['codes'])} code(s)")
        for c in res["codes"]:
            print("  payload:", c["payload"][:100])
            show_one(c["result"], c["result"]["kind"])
    else:
        show_one(res, kind)


main()

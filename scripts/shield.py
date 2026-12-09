"""Check a QR image, a UPI link or a web address:  python scripts/shield.py <image | upi://... | https://...>"""
import json, sys
from pathlib import Path
from fraudcopilot.shield import qr

arg = sys.argv[1]
res = qr.analyse_image(arg) if Path(arg).is_file() else qr.classify(arg)
print(json.dumps(res, indent=2, ensure_ascii=False))

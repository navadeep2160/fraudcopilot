"""Make harmless test QR images in data/synthetic/qr and report what the checker says about each."""
import json
from pathlib import Path
import qrcode
from PIL import Image
from fraudcopilot.shield import qr

CASES = {
    "valid": "upi://pay?pa=shop@okbank&pn=Ravi%20Store&am=250&cu=INR&tn=Order",
    "bad_amount": "upi://pay?pa=shop@okbank&pn=Ravi%20Store&am=-250",
    "duplicate_payee": "upi://pay?pa=shop@okbank&pa=other@okbank&pn=Ravi%20Store&am=250",
    "refund_lure": "upi://pay?pa=shop@okbank&pn=Refund%20Desk&am=999&tn=Claim%20your%20cashback",
    "short_link": "http://bit.ly/abc123",
    "wifi": "WIFI:S:cafe;T:WPA;P:secret;;",
}
out = Path("data/synthetic/qr"); out.mkdir(parents=True, exist_ok=True)
for name, text in CASES.items():
    qrcode.make(text).save(out / f"{name}.png")
a, b = qrcode.make(CASES["valid"]).convert("RGB"), qrcode.make(CASES["short_link"]).convert("RGB")
both = Image.new("RGB", (a.width + b.width + 60, max(a.height, b.height) + 40), "white")
both.paste(a, (20, 20)); both.paste(b, (a.width + 40, 20))
both.save(out / "two_codes.png")
print(f"{'file':20} {'codes':5} status")
for f in sorted(out.glob("*.png")):
    r = qr.analyse_image(str(f))
    print(f"{f.stem:20} {len(r['codes']):5} " + ", ".join(c["result"]["status"] for c in r["codes"]))

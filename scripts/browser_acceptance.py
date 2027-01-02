"""Optional Playwright smoke test against a running private instance using the signed fixture."""

import argparse
import base64
import io
import json
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import sync_playwright
import qrcode

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("url")
    p.add_argument("--chromium")
    p.add_argument(
        "--axe",
        type=Path,
        help="Local axe-core JavaScript bundle for optional WCAG scans",
    )
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args()
    if urlsplit(args.url).hostname not in {"127.0.0.1", "localhost"}:
        p.error("Use loopback")
    qr = io.BytesIO()
    qrcode.make("upi://pay?pa=demo@invalid&am=125&cu=INR").save(qr, format="PNG")
    apk = base64.b64decode(Path("tests/fixtures/inventory.b64").read_bytes())
    result = {"viewport": [390, 844], "forms": {}}
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=args.chromium)
        page = browser.new_page(viewport={"width": 390, "height": 844})
        page.goto(args.url)
        if args.axe:
            page.route(
                "**/qa-only-axe.js",
                lambda route: route.fulfill(
                    path=str(args.axe.resolve()), content_type="application/javascript"
                ),
            )
            page.add_script_tag(url=args.url.rstrip("/") + "/qa-only-axe.js")
            result["accessibility"] = {}
            for kind in ("message", "url", "upi", "qr", "apk", "offer", "recovery"):
                page.select_option("#kind", kind)
                result["accessibility"][kind] = page.evaluate("""async () => {
                    const audit = await axe.run(document, {runOnly: {type: "tag", values: ["wcag2a","wcag2aa","wcag21a","wcag21aa"]}});
                    return {violations: audit.violations.map(v => ({rule: v.id, impact: v.impact, targets: v.nodes.map(n => n.target)})),
                            passes: audit.passes.length, incomplete: audit.incomplete.length};
                }""")
        for kind in ("message", "qr", "apk", "recovery"):
            page.select_option("#kind", kind)
            if kind == "message":
                page.select_option("#lang", "hi")
                page.fill("#value", "अभी OTP भेजें")
            elif kind in {"qr", "apk"}:
                page.set_input_files(
                    "#file",
                    {
                        "name": "case." + ("png" if kind == "qr" else "apk"),
                        "mimeType": "image/png"
                        if kind == "qr"
                        else "application/octet-stream",
                        "buffer": qr.getvalue() if kind == "qr" else apk,
                    },
                )
            else:
                page.fill("#txdate", "2027-01-01")
                page.locator("#recrow summary").click()
                page.select_option("#bank_type", "commercial")
                page.select_option("#classification", "bank_fault")
            with page.expect_response(
                lambda r: r.url.endswith("/report.json"), timeout=150000
            ):
                page.click("#run")
            page.locator("#summary").wait_for(state="visible")

            obj = json.loads(page.locator("#raw").text_content())
            assert (
                obj["kind"] == kind
                and obj["evidence"]
                and page.locator("#guidance").inner_text()
            )
            if kind == "apk":
                assert obj.get("guest_status") == "inspected"
            if kind == "recovery":
                assert obj["result"]["framework"]["primary_source"]
            result["forms"][kind] = obj["risk"]["verdict"]
        assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
        assert page.evaluate(
            "[...document.querySelectorAll('input,textarea,select')].every(e=>e.labels?.length)"
        )
        result["horizontal_overflow"] = False
        result["form_controls_labelled"] = True
        browser.close()
    args.out.write_text(json.dumps(result, indent=2) + "\n")
    if any(r["violations"] for r in result.get("accessibility", {}).values()):
        raise SystemExit("Accessibility violations detected. See receipt.")

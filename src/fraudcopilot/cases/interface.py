"""Loopback-only review interface. Uploaded files are bounded and temporary."""

import argparse
import base64
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import tempfile
from . import Cases
from ..re.investigate import investigate
from ..shield.citizen import assess, offer, recovery

PAGE = Path(__file__).with_name("local.html")


def evaluate(data):
    kind = data["kind"]
    if kind in ("apk", "qr"):
        raw = base64.b64decode(data["file"], validate=True)
        if not 0 < len(raw) <= 8 * 1024 * 1024:
            raise ValueError("File exceeds local upload budget")
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / ("input.apk" if kind == "apk" else "input.png")
            p.write_bytes(raw)
            if kind == "apk":
                r = investigate(str(p), str(Path(tmp) / "out"), str(Path(tmp) / "work"))
                r.pop("package_dir", None)
                return r
            result = assess("qr", str(p))
    else:
        value = data["value"]
        if not isinstance(value, str) or len(value) > 8192:
            raise ValueError("Invalid text")
        result = (
            offer(value)
            if kind == "offer"
            else recovery(value, description=str(data.get("description", ""))[:8192])
            if kind == "recovery"
            else assess(kind, value, data.get("language"))
        )
    from ..shield.report import build

    return build(kind, result)


def serve(store, key, port):
    if len(key) < 16:
        raise ValueError("Set FC_CASE_KEY to a private key of at least 16 characters")

    class Handler(BaseHTTPRequestHandler):
        def send(self, status, body, ctype="application/json"):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
            )
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/":
                self.send(200, PAGE.read_bytes(), "text/html; charset=utf-8")
            else:
                self.send(404, b"{}")

        def do_POST(self):
            if not hmac.compare_digest(
                self.headers.get("X-Case-Key", "").encode(), key.encode()
            ):
                return self.send(403, b"{}")
            try:
                n = int(self.headers.get("Content-Length", "0"))
                if (
                    not 0 < n <= 12 * 1024 * 1024
                    or self.headers.get_content_type() != "application/json"
                ):
                    return self.send(400, b"{}")
                data = json.loads(self.rfile.read(n))
                if self.path == "/assess":
                    report = evaluate(data)
                    value = {
                        "id": store.save(report, "local-reviewer"),
                        "report": report,
                    }
                elif self.path == "/queue":
                    value = {"queue": store.queue()}
                else:
                    return self.send(404, b"{}")
                self.send(200, json.dumps(value).encode())
            except (ValueError, KeyError, TypeError, OSError, RuntimeError):
                self.send(400, b'{"error":"Case input could not be processed"}')

    with ThreadingHTTPServer(("127.0.0.1", port), Handler) as http:
        print(
            f"Fraud Copilot listening at http://127.0.0.1:{http.server_port}",
            flush=True,
        )
        http.serve_forever()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--db", type=Path, default=Path("workspace/cases.sqlite"))
    sub = p.add_subparsers(dest="cmd", required=True)
    web = sub.add_parser("serve")
    web.add_argument("--port", type=int, default=8765)
    save = sub.add_parser("save")
    save.add_argument("report", type=Path)
    save.add_argument("--actor", required=True)
    tag = sub.add_parser("label")
    for k in ("key", "actor", "label", "source"):
        tag.add_argument(k)
    sub.add_parser("queue")
    sub.add_parser("verify")
    args = p.parse_args()
    store = Cases(args.db)
    if args.cmd == "serve":
        serve(store, os.getenv("FC_CASE_KEY", ""), args.port)
    elif args.cmd == "save":
        print(store.save(json.loads(args.report.read_text()), args.actor))
    elif args.cmd == "label":
        store.label(args.key, args.actor, args.label, args.source)
    elif args.cmd == "queue":
        print(json.dumps(store.queue()))
    elif not store.verify():
        raise SystemExit("Audit verification failed")
    else:
        print("Audit verified")


if __name__ == "__main__":
    main()

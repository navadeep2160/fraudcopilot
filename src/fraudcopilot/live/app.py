"""Live intake and expiring, capability-scoped jobs for a single local worker process."""

import asyncio
import base64
from contextlib import asynccontextmanager
import hashlib
import hmac
import html
import io
import json
import os
from pathlib import Path
import secrets
import sqlite3
import threading
import time

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, Response, StreamingResponse
from fraudcopilot.cases import Cases
from fraudcopilot.cases.interface import evaluate

MAX_BODY = 12 * 1024 * 1024
TTL = 3600
KINDS = {"message", "url", "upi", "qr", "apk", "offer", "recovery"}
ROOT = Path(__file__).resolve().parents[3]


def pdf_bytes(lines):
    from reportlab.pdfgen.canvas import Canvas
    from textwrap import wrap

    output = io.BytesIO()
    canvas = Canvas(output, invariant=1)
    y = 790
    for line in lines:
        for part in wrap(str(line), 88) or [""]:
            if y < 55:
                canvas.showPage()
                y = 790
            canvas.drawString(40, y, part)
            y -= 15
    canvas.save()
    return output.getvalue()


def validate(data):
    if not isinstance(data, dict) or data.get("kind") not in KINDS:
        raise ValueError("Unknown input type")
    if data["kind"] in {"apk", "qr"}:
        raw = base64.b64decode(data["file"], validate=True)
        if not 0 < len(raw) <= 8 * 1024 * 1024:
            raise ValueError("Upload size")
        if data["kind"] == "apk" and not raw.startswith(b"PK\x03\x04"):
            raise ValueError("APK file header")
        if data["kind"] == "qr" and not raw.startswith(
            (b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff")
        ):
            raise ValueError("Use PNG or JPEG")
    elif not isinstance(data.get("value"), str) or not 0 < len(data["value"]) <= 8192:
        raise ValueError("Text length")
    return data


def create_app(path=None, key=None):
    path = Path(path or os.getenv("FC_LIVE_DB", "workspace/intake.sqlite"))
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    analyst = key or os.getenv("FC_CASE_KEY", "")
    cases = Cases(path.with_name(path.stem + "-cases.sqlite"))

    def db():
        cn = sqlite3.connect(path, timeout=10)
        cn.execute("PRAGMA synchronous=NORMAL")
        cn.row_factory = sqlite3.Row
        return cn

    with db() as c:
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA secure_delete=ON")
        c.execute(
            "CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY, token TEXT, state TEXT, data TEXT, result TEXT, created REAL, updated REAL)"
        )
        c.execute("CREATE TABLE IF NOT EXISTS events(job TEXT, step TEXT, stamp REAL)")
        c.execute("CREATE INDEX IF NOT EXISTS job_events ON events(job)")
        c.execute("CREATE INDEX IF NOT EXISTS job_state ON jobs(state, created)")
        if "apk_job" not in {r[1] for r in c.execute("PRAGMA table_info(jobs)")}:
            c.execute("ALTER TABLE jobs ADD COLUMN apk_job INTEGER NOT NULL DEFAULT 0")
            c.execute(
                "UPDATE jobs SET apk_job=1 WHERE data IS NOT NULL AND json_extract(data,'$.kind')='apk'"
            )
        c.execute("CREATE INDEX IF NOT EXISTS job_pick ON jobs(apk_job,state,created)")
        c.execute("""CREATE TABLE IF NOT EXISTS daily(
            day TEXT, kind TEXT, verdict TEXT, score_bin TEXT, tool_gap INTEGER,
            count INTEGER NOT NULL, PRIMARY KEY(day,kind,verdict,score_bin,tool_gap))""")
    os.chmod(path, 0o600)
    wakes = {False: threading.Event(), True: threading.Event()}
    stopped = threading.Event()
    subscribers = {}

    def notify(jid):
        for signal in subscribers.get(jid, ()):
            signal.set()

    def work(apk_worker, loop):
        wake = wakes[apk_worker]
        purge_after = 0.0
        while not stopped.is_set():
            wake.clear()
            with db() as c:
                c.execute("BEGIN IMMEDIATE")
                if not apk_worker and time.monotonic() >= purge_after:
                    old = time.time() - TTL
                    c.execute(
                        "DELETE FROM events WHERE job IN (SELECT id FROM jobs WHERE created < ? AND state != 'running')",
                        (old,),
                    )
                    c.execute(
                        "DELETE FROM jobs WHERE created < ? AND state != 'running'",
                        (old,),
                    )
                    purge_after = time.monotonic() + 60
                row = c.execute(
                    "SELECT id,data FROM jobs WHERE state='queued' AND apk_job=? ORDER BY created LIMIT 1",
                    (int(apk_worker),),
                ).fetchone()
                if row:
                    c.execute(
                        "UPDATE jobs SET state='running', updated=? WHERE id=?",
                        (time.time(), row["id"]),
                    )
                    c.execute(
                        "INSERT INTO events VALUES(?,?,?)",
                        (row["id"], "running", time.time()),
                    )
            if not row:
                wake.wait(1)
                continue
            loop.call_soon_threadsafe(notify, row["id"])
            data = {"kind": "unknown"}
            try:
                data = json.loads(row["data"])
                report = evaluate(data)
                state = "complete"
            except Exception as exc:
                state = "failed"
                report = {
                    "status": "Needs Verification",
                    "error_type": type(exc).__name__,
                }
            risk = report.get("risk", {})
            hmodel = report.get("model") or {}
            value = hmodel.get("score")
            score_bin = "unavailable" if value is None else str(min(9, int(value * 10)))
            # Fixed request kinds and aggregate outcomes only. No submitted details enter telemetry.
            day = time.strftime("%Y-%m-%d", time.gmtime())
            kind = data.get("kind", "unknown") if isinstance(data, dict) else "unknown"
            gap = int(
                state == "failed"
                or report.get("guest_status") == "unavailable or rejected"
            )
            with db() as c:
                c.execute(
                    "INSERT INTO daily VALUES(?,?,?,?,?,1) ON CONFLICT(day,kind,verdict,score_bin,tool_gap) DO UPDATE SET count=count+1",
                    (
                        day,
                        kind,
                        risk.get("verdict", "Needs Verification"),
                        score_bin,
                        gap,
                    ),
                )
                c.execute(
                    "UPDATE jobs SET state=?,data=NULL,result=?,updated=? WHERE id=?",
                    (
                        state,
                        json.dumps(report, ensure_ascii=False),
                        time.time(),
                        row["id"],
                    ),
                )
                c.execute(
                    "INSERT INTO events VALUES(?,?,?)", (row["id"], state, time.time())
                )
            if not stopped.is_set():
                loop.call_soon_threadsafe(notify, row["id"])

    @asynccontextmanager
    async def life(app):
        with db() as c:
            c.execute(
                "INSERT INTO events SELECT id,'interrupted',? FROM jobs WHERE state='running'",
                (time.time(),),
            )
            c.execute("UPDATE jobs SET state='queued' WHERE state='running'")
        stopped.clear()
        loop = asyncio.get_running_loop()
        threads = [
            threading.Thread(target=work, args=(apk, loop), daemon=True)
            for apk in (False, True)
        ]
        for thread in threads:
            thread.start()
        try:
            yield
        finally:
            stopped.set()
            for wake in wakes.values():
                wake.set()
            await asyncio.gather(
                *(asyncio.to_thread(thread.join) for thread in threads)
            )

    app = FastAPI(title="Fraud Copilot", lifespan=life)

    @app.middleware("http")
    async def response_headers(request, call_next):
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; "
            "object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        )
        return response

    def privileged(req):
        if len(analyst) < 16 or not hmac.compare_digest(
            req.headers.get("X-Case-Key", "").encode(), analyst.encode()
        ):
            raise HTTPException(403, "Analyst key required")

    def job(jid, req):
        with db() as c:
            row = c.execute(
                "SELECT * FROM jobs WHERE id=? AND created>=?", (jid, time.time() - TTL)
            ).fetchone()
        token = req.headers.get("X-Job-Token", "")
        if not row or not hmac.compare_digest(
            row["token"], hashlib.sha256(token.encode()).hexdigest()
        ):
            raise HTTPException(404, "Unknown job")
        return row

    @app.get("/", response_class=HTMLResponse)
    def index():
        return (Path(__file__).parent / "web" / "index.html").read_text()

    @app.get("/client.js")
    def client():
        return Response(
            (Path(__file__).parent / "web/client.js").read_text(),
            media_type="application/javascript",
        )

    @app.get("/sw.js")
    def sw():
        return Response(
            "self.addEventListener('fetch',()=>{});",
            media_type="application/javascript",
        )

    @app.get("/icon.png")
    def icon():
        from PIL import Image, ImageDraw

        img = Image.new("RGB", (192, 192), "#174b43")
        draw = ImageDraw.Draw(img)
        draw.line([(40, 94), (78, 132), (153, 54)], fill="white", width=15)
        f = io.BytesIO()
        img.save(f, "PNG")
        return Response(f.getvalue(), media_type="image/png")

    @app.get("/app.webmanifest")
    def manifest():
        return {
            "name": "Fraud Copilot",
            "short_name": "Fraud Copilot",
            "start_url": "/",
            "display": "standalone",
            "icons": [{"src": "/icon.png", "sizes": "192x192", "type": "image/png"}],
        }

    @app.get("/api/analyst/cases/{case_id}")
    def detail(case_id: str, req: Request):
        privileged(req)
        from contextlib import closing

        with closing(cases.connect()) as c:
            row = c.execute(
                "SELECT report FROM cases WHERE id=?", (case_id,)
            ).fetchone()
        if not row:
            raise HTTPException(404)
        return json.loads(row[0])

    @app.get("/health")
    def health():
        with db() as c:
            c.execute("SELECT 1").fetchone()
        return {"service": "ready"}

    @app.get("/api/versions")
    def versions():
        registry = json.loads((ROOT / "data/demo/reference_registry.json").read_text())
        return {
            "reference_registry": registry,
            "reference_pack_configured": bool(os.getenv("FC_REFERENCE_MODELS")),
            "local_model": os.getenv("FC_LOCAL_MODEL"),
            "vm_configured": bool(os.getenv("FC_VM_KERNEL")),
        }

    @app.get("/metrics")
    def metrics(req: Request):
        privileged(req)
        with db() as c:
            return dict(c.execute("SELECT state,count(*) FROM jobs GROUP BY state"))

    @app.get("/api/analyst/drift")
    def daily(req: Request):
        privileged(req)
        with db() as c:
            rows = c.execute(
                "SELECT * FROM daily ORDER BY day DESC,kind,score_bin"
            ).fetchall()
        return {
            "population": "submitted jobs",
            "unit": "counts per UTC day",
            "score_bins": "historical APK score in tenths; unavailable for other tasks",
            "rows": [dict(r) for r in rows],
        }

    @app.post("/api/evidence-pack/{fmt}")
    async def evidence_pack(fmt: str, req: Request):
        from .pack import build

        if fmt not in ("json", "pdf"):
            raise HTTPException(404)
        raw = bytearray()
        async for part in req.stream():
            if len(raw) + len(part) > MAX_BODY:
                raise HTTPException(413)
            raw.extend(part)
        try:
            pack = build(json.loads(raw))
        except (ValueError, KeyError, TypeError):
            raise HTTPException(422, "Invalid evidence or digest")
        if fmt == "pdf":
            fw = pack["recovery"]
            lines = [
                "Fraud Copilot | Reporting draft",
                *[" ".join(map(str, r.values())) for r in pack["timeline"]],
                *[" ".join(map(str, r.values())) for r in pack["attachment_inventory"]],
                *pack["messages"],
                "Reported APK digest " + (pack["apk_sha256"] or "unavailable"),
                *[
                    r["recipient"] + " | " + r["text"] + " | " + r["source"]
                    for r in pack["drafts"]
                ],
                *fw["observations"],
                *fw["unknown"],
                *fw["steps"],
                "Source: " + fw.get("primary_source", fw["reporting_portal"]),
                "Clauses: " + ", ".join(fw["clauses"]),
            ]
            if fw.get("estimate_inr") is not None:
                lines.append("Conditional estimate INR " + fw["estimate_inr"])
            if fw.get("response_outer_date"):
                lines.append("Resolution outer date " + fw["response_outer_date"])
            return Response(
                pdf_bytes(lines),
                media_type="application/pdf",
                headers={"Cache-Control": "no-store"},
            )
        from fastapi.responses import JSONResponse

        return JSONResponse(pack, headers={"Cache-Control": "no-store"})

    @app.post("/api/jobs", status_code=202)
    async def submit(req: Request):
        if req.headers.get("content-type", "").split(";")[0] != "application/json":
            raise HTTPException(415)
        body = bytearray()
        async for chunk in req.stream():
            if len(body) + len(chunk) > MAX_BODY:
                raise HTTPException(413)
            body.extend(chunk)
        try:
            data = validate(json.loads(body))
        except (TypeError, ValueError, KeyError):
            raise HTTPException(422, "Invalid submission")
        now = time.time()
        jid, token = secrets.token_hex(16), secrets.token_urlsafe(32)
        with db() as c:
            c.execute("BEGIN IMMEDIATE")
            if (
                c.execute(
                    "SELECT count(*) FROM jobs WHERE created>?", (now - 60,)
                ).fetchone()[0]
                >= 120
            ):
                raise HTTPException(429, "Minute intake limit reached")
            c.execute(
                "INSERT INTO jobs VALUES(?,?,'queued',?,NULL,?,?,?)",
                (
                    jid,
                    hashlib.sha256(token.encode()).hexdigest(),
                    json.dumps(data),
                    now,
                    now,
                    int(data["kind"] == "apk"),
                ),
            )
            c.execute("INSERT INTO events VALUES(?,?,?)", (jid, "queued", now))
        wakes[data["kind"] == "apk"].set()
        return {"id": jid, "token": token, "expires_in": TTL}

    @app.get("/api/jobs/{jid}")
    def status(jid: str, req: Request):
        r = job(jid, req)
        return {"state": r["state"], "elapsed_seconds": r["updated"] - r["created"]}

    @app.get("/api/jobs/{jid}/events")
    async def events(jid: str, req: Request):
        job(jid, req)

        async def stream():
            signal = asyncio.Event()
            subscribers.setdefault(jid, set()).add(signal)
            sequence = 0
            try:
                while True:
                    signal.clear()
                    with db() as c:
                        rows = c.execute(
                            "SELECT rowid,step FROM events WHERE job=? AND rowid>? ORDER BY rowid",
                            (jid, sequence),
                        ).fetchall()
                    for event in rows:
                        sequence = event[0]
                        yield "data: " + json.dumps({"state": event[1]}) + "\n\n"
                        if event[1] in ("complete", "failed"):
                            return
                    try:
                        await asyncio.wait_for(signal.wait(), timeout=15)
                    except asyncio.TimeoutError:
                        if await req.is_disconnected():
                            return
                        if not rows:
                            with db() as c:
                                if not c.execute(
                                    "SELECT 1 FROM jobs WHERE id=?", (jid,)
                                ).fetchone():
                                    return
                        yield ": heartbeat\n\n"
            finally:
                subscribers[jid].discard(signal)
                if not subscribers[jid]:
                    del subscribers[jid]

        return StreamingResponse(
            stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store"},
        )

    @app.get("/api/jobs/{jid}/report.{fmt}")
    def result(jid: str, fmt: str, req: Request):
        row = job(jid, req)
        if not row["result"]:
            raise HTTPException(409)
        obj = json.loads(row["result"])
        if fmt == "json":
            return obj
        lines = [
            obj.get("risk", {}).get("verdict", obj.get("status", "Needs Verification"))
        ]
        risk = obj.get("risk", {})
        if risk.get("assessment_scope"):
            lines.append("Scope: " + risk["assessment_scope"])
        lines.extend("Unverified: " + gap for gap in risk.get("not_observed", []))
        lines.extend(
            f"{e['id']} · {e['value']} · {e['location']}"
            for e in obj.get("evidence", [])
        )
        if fmt == "pdf":
            return Response(pdf_bytes(lines), media_type="application/pdf")
        if fmt == "html":
            return HTMLResponse(
                "<h1>Fraud Copilot</h1>"
                + "".join("<p>" + html.escape(l) + "</p>" for l in lines)
            )
        raise HTTPException(404)

    review_slot = threading.BoundedSemaphore(1)

    @app.post("/api/jobs/{jid}/code-review")
    def code_review(jid: str, req: Request):
        privileged(req)
        row = job(jid, req)
        if row["state"] != "complete":
            raise HTTPException(409, "Wait for the isolated analysis")
        report = json.loads(row["result"])
        graph = report.get("code_excerpt")
        if not graph:
            raise HTTPException(422, "The case has no validated code excerpt")
        model = os.getenv("FC_LOCAL_MODEL")
        if not model:
            return {"status": "disabled", "claims": [], "reads": 0}
        if not review_slot.acquire(blocking=False):
            raise HTTPException(429, "A local code review is already running")
        try:
            from fraudcopilot.evidence import EvidenceStore
            from fraudcopilot.llm import review

            records = EvidenceStore()
            for item in report["evidence"]:
                rebuilt = records.add(**{k: v for k, v in item.items() if k != "id"})
                if rebuilt.id != item["id"]:
                    raise HTTPException(409, "Case evidence order changed")
            return review(graph, records, model)
        finally:
            review_slot.release()

    @app.post("/api/jobs/{jid}/save")
    def save(jid: str, req: Request):
        privileged(req)
        row = job(jid, req)
        if row["state"] != "complete":
            raise HTTPException(409)
        from .privacy import case_summary

        report = json.loads(row["result"])
        retain = req.headers.get("X-Retain-Details") == "yes"
        return {
            "case_id": cases.save(
                report if retain else case_summary(report), "local-analyst"
            ),
            "retention": "full" if retain else "summary",
        }

    @app.get("/api/analyst/queue")
    def queue(req: Request):
        privileged(req)
        return {"queue": cases.queue(), "audit_valid": cases.verify()}

    @app.post("/api/analyst/label")
    def label(data: dict, req: Request):
        privileged(req)
        try:
            if not data["reason"].strip() or len(data["reason"]) > 512:
                raise ValueError()
            cases.label(data["id"], "local-analyst", data["label"], data["reason"])
        except (ValueError, KeyError, TypeError):
            raise HTTPException(422)
        return {"saved": True}

    return app
